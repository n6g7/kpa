//! The sign-in flow, after the gate (`docs/browser.md` § 7.5): the request is
//! checked, the passkeys that can answer are found, the locked databases that
//! could are offered, the user approves one on screen (unlocking a database
//! first, if that is what they chose) unless the site's `confirm` says there
//! is nothing to ask, it signs, and a line is logged.
//!
//! Each step decides or does one thing, and none repeats another's. Asking only
//! asks: it brings back which passkey the user approved, or why none was. The
//! flow is two stages in a straight line: a first question, and if its answer
//! was an unlock, the unlock and a second question about that database's
//! passkeys alone; each stage first decides whether it has a question at all
//! (`without_asking`). Signing has no authorization in it: the check that the
//! approval is still good, which is that the unlock the passkey was found in
//! is still the database's, is this flow's, made in the same hold of the
//! database as the signature, and so is what an answered sign-in leaves in the
//! database's state. No guard of a database is held across a prompt.

use std::io;

use super::candidates::Candidate;
use super::client_data::ClientData;
use super::prompts::{Ask, Menu, Pick, lone_unlock, menu, unlock_question, without_asking};
use super::site;
use crate::authn::Requester;
use crate::cancel::CancelToken;
use crate::config::Confirm;
use crate::databases::Open;
use crate::frontends::browser::Api;
use crate::frontends::browser::proto::{Error, SignInRequest, SignedIn};
use crate::frontends::browser::unlock::NotUnlocked;
use crate::log;
use crate::notify::{Approval, Kind, Notice};
use crate::output::{quoted, shown_host};
use crate::passkeys::Assertion;
use crate::prompt::Declined;

/// The passkey a sign-in goes ahead with, and whether the user was asked
/// about it.
#[derive(Debug)]
struct Approved {
    candidate: Candidate,
    /// The user answered a prompt about this sign-in: the approval, or the
    /// choice of an account. Only then is it activity for its database, and a
    /// `confirm = "once"` kept; a sign-in that asked nothing is neither.
    on_screen: bool,
}

impl Approved {
    /// `candidate` with nobody asked about it: its site's `confirm` says there
    /// is nothing to ask.
    fn unasked(candidate: &Candidate) -> Approved {
        Approved {
            candidate: candidate.clone(),
            on_screen: false,
        }
    }

    /// How the sign-in was approved, in the words of the log line.
    fn words(&self) -> String {
        if self.on_screen {
            "approved on screen".to_string()
        } else {
            format!("not asked (confirm = \"{}\")", self.candidate.confirm)
        }
    }
}

/// Why a request that had passkeys to answer it was not signed, as the log
/// line says it. The user's choice of another authenticator and a dismissed
/// password prompt that was the first question hand the request back to the
/// browser; all the others are a refusal.
#[derive(Debug, thiserror::Error)]
enum NotSigned {
    #[error("the user chose another authenticator")]
    AnotherAuthenticator,
    #[error("the password prompt was dismissed")]
    UnlockDismissed,
    #[error("approval {0}")]
    NotApproved(Declined),
    #[error("the confirm prompt failed: {0}")]
    PromptFailed(io::Error),
    #[error("{0}")]
    NotUnlocked(NotUnlocked),
    #[error("the requester left")]
    RequesterLeft,
    #[error("the screen is locked, or the requester is not on the desktop")]
    NoDisplay,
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
            NotSigned::AnotherAuthenticator | NotSigned::UnlockDismissed => {
                Error::AnotherAuthenticator
            }
            NotSigned::NoDisplay => Error::NoDisplay,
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
    ///   passkey that answers it, and no locked one is offered, with no prompt.
    ///   For a request that is `waiting`, a page that asked as it loaded and
    ///   waits for a passkey to be picked, only the databases that have
    ///   `autofill` on for the site count, and its prompts have no `Use another
    ///   authenticator` line: the page is with the browser already;
    /// - otherwise the user is asked which passkey signs, or whether to unlock
    ///   the one locked database that could, and the answer is the assertion
    ///   if they approved a passkey that is still good, `another_authenticator`
    ///   if they asked for another, and `refused` for any other end. Nobody is
    ///   asked when one passkey is all there is to sign with and its site's
    ///   `confirm` doesn't ask for it (`without_asking`): it is signed with at
    ///   once.
    ///
    /// A locked database is offered when its cache of hashes holds a passkey
    /// for the site that no candidate is already (`locked_on_offer`). Picking
    /// one unlocks it on screen, and the request goes on with that database's
    /// passkeys alone, which `confirm` decides about as it does for an unlocked
    /// database: the unlock approved nothing.
    ///
    /// `requester_left` makes the token that is cancelled when the requester
    /// leaves, which ends the prompt, and nothing is signed for a requester
    /// that has: nobody is left to take the answer. It is called once, just
    /// before the first prompt is raised, and not at all for a request answered
    /// without one, a sign-in that asks nothing included: watching a requester
    /// costs a thread, and most requests a client sends are for sites that have
    /// no passkey here. The unlock's prompt ends with it too, but a password
    /// already typed unlocks the database all the same.
    ///
    /// A sign-in the user approved on screen counts as activity for its
    /// database, and with `confirm = "once"` is kept for its passkey until the
    /// database locks. A refusal, and a sign-in that asked nothing, do neither.
    /// One sign-in that was signed, and any that was refused, whether or not a
    /// prompt was up, are logged with the site's id and the databases, and how
    /// a signed one was approved; a request handed back to the browser, and
    /// one whose requester left, are logged at `debug` and without the site: a
    /// client is expected to send kpa the passkey requests of every site, and
    /// the log is no record of them.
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
            waiting,
        } = request;
        if !site::serves(origin, top_origin, site) {
            log::debug(format_args!(
                "passkey sign-in handed back: not a request kpa serves"
            ));
            return Err(Error::SiteMismatch);
        }
        let (candidates, locked) = self.candidates(site, allow, *waiting);
        let unlockable = self.locked_on_offer(locked, site, allow, &candidates);
        if candidates.is_empty() && unlockable.is_empty() {
            log::debug(format_args!(
                "passkey sign-in handed back: no passkey answers the request"
            ));
            return Err(Error::NoPasskey);
        }

        let approved =
            match self.chosen(request, &candidates, &unlockable, requester, requester_left) {
                Ok(approved) => approved,
                Err(not_signed) => {
                    log_not_signed(site, &databases_of(&candidates, &unlockable), &not_signed);
                    return Err(not_signed.into());
                }
            };
        let outcome = self.signed(&approved, ClientData::new(challenge, origin));
        log_signed(site, &approved, &outcome);
        if outcome.is_ok() {
            self.notifier.notice(signed_notice(site, &approved));
        }
        outcome.map_err(Error::from)
    }

    /// The passkey to sign in to `request`'s site with, and whether the user was
    /// asked about it, or why there is none: the only one, if its site's `confirm`
    /// doesn't ask; else the one they picked among `candidates`; or, if they
    /// chose to unlock a database of `unlockable` (or it was the only thing to
    /// ask), the one that is alone in that database once it is unlocked, if its
    /// `confirm` doesn't ask, and else the one they approved among its.
    ///
    /// Calls `requester_left` once, just before the first prompt: never for a
    /// sign-in that asks nothing.
    fn chosen(
        &self,
        request: &SignInRequest,
        candidates: &[Candidate],
        unlockable: &[String],
        requester: &Requester,
        requester_left: impl FnOnce() -> CancelToken,
    ) -> Result<Approved, NotSigned> {
        let SignInRequest {
            site,
            allow,
            waiting,
            ..
        } = request;
        if let Some(only) = without_asking(candidates, unlockable) {
            return Ok(Approved::unasked(only));
        }
        let left = requester_left();
        let lone = lone_unlock(candidates, unlockable);
        let first = match lone {
            Some(db) => Pick::Unlock(db),
            None => self.asked(
                &menu(site, candidates, unlockable, *waiting),
                candidates,
                unlockable,
                requester,
                &left,
            )?,
        };
        let Pick::Unlock(db) = first else {
            return approved_by(first);
        };

        self.unlock_to_sign_in(db, site, lone.is_some(), requester, &left)?;
        let alone = self
            .candidates_in(db, site, allow)
            .map_err(|_| NotSigned::Locked)?;
        if alone.is_empty() {
            return Err(NotSigned::NothingOnceUnlocked);
        }
        if let Some(only) = without_asking(&alone, &[]) {
            return Ok(Approved::unasked(only));
        }
        let second = self.asked(
            &menu(site, &alone, &[], *waiting),
            &alone,
            &[],
            requester,
            &left,
        )?;
        approved_by(second)
    }

    /// Asks the user `menu` and brings back what they picked, or why they
    /// picked nothing. The prompt ends with a lock of any database a
    /// candidate is in or `unlockable` names, whether it is on screen or waits its
    /// turn, and when the requester leaves. The gate is read once those tokens
    /// are taken, so that a screen lock either shows in that read, which
    /// refuses, or cancels a token: no prompt is raised behind a locker. A
    /// requester that has left is never given an approval, whatever the prompt
    /// came to: an answer that came as it left is not taken.
    fn asked<'a>(
        &self,
        menu: &Menu<'a>,
        candidates: &[Candidate],
        unlockable: &[String],
        requester: &Requester,
        left: &CancelToken,
    ) -> Result<Pick<'a>, NotSigned> {
        let mut cancels_prompt = unlocks_of(candidates);
        cancels_prompt.extend(
            unlockable
                .iter()
                .filter_map(|db| self.databases.until_locked(db).ok()),
        );
        cancels_prompt.push(left.clone());
        self.gate(requester).map_err(|_| NotSigned::NoDisplay)?;
        let token = CancelToken::any(&cancels_prompt);
        let asked = match &menu.ask {
            Ask::Approval(approval) => {
                self.passkey_prompt
                    .approve(approval, &token)
                    .map(|outcome| {
                        outcome
                            .answered()
                            .map(|decision| menu.pick_decision(decision))
                    })
            }
            Ask::Choice(choice) => self
                .passkey_prompt
                .choose(choice, &token)
                .map(|outcome| outcome.answered().map(|line| menu.pick(line))),
        };
        if left.is_cancelled() {
            return Err(NotSigned::RequesterLeft);
        }
        asked
            .map_err(NotSigned::PromptFailed)?
            .map_err(NotSigned::NotApproved)
    }

    /// Unlocks the database `db` on screen to sign in to `site`, as the popup's
    /// unlock does. The requester leaving ends the fingerprint's sheet and keeps
    /// the password prompt from being raised, and doesn't end it once it is up
    /// (`docs/browser.md` § 7.5). A requester that has left is told so,
    /// whatever came of the unlock: a password typed after it left does unlock
    /// the database, and nothing more is done. `lone` says that the password prompt was the first thing the user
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
            &format!("unlock \"{db}\" to sign in to {site}"),
            Some(left),
        );
        if left.is_cancelled() {
            return Err(NotSigned::RequesterLeft);
        }
        unlocked.map_err(|not_unlocked| unlock_ended(not_unlocked, lone))
    }

    /// Signs in with the passkey that was approved, if the unlock it was found
    /// in is still its database's. The token of that unlock is read under the
    /// same hold of the database as the signature, so a lock after the decision
    /// is seen, and so is one followed by an unlock, whose token is another.
    /// What an answered sign-in leaves in the database's state is left in this
    /// hold too, once there is an assertion: a failed signature leaves nothing.
    fn signed(&self, approved: &Approved, client_data: ClientData) -> Result<SignedIn, NotSigned> {
        let Approved { candidate, .. } = approved;
        let mut open = self
            .databases
            .open(&candidate.db)
            .map_err(|_| NotSigned::Locked)?;
        if candidate.unlock.is_cancelled() {
            return Err(NotSigned::Locked);
        }
        let Assertion {
            credential_id,
            authenticator_data,
            signature,
            user_handle,
        } = Assertion::sign(&open, &candidate.passkey, &client_data.hash)
            .ok_or(NotSigned::SigningFailed)?;
        self.record_approval(&mut open, approved);
        Ok(SignedIn {
            credential_id,
            client_data: client_data.json,
            authenticator_data,
            signature,
            user_handle,
        })
    }

    /// What a sign-in the user answered leaves in the state of the database it
    /// signed in: activity, and with `confirm = "once"` the approval, kept for
    /// the passkey until the lock that ends `open`'s unlock. A sign-in that
    /// asked nothing leaves neither.
    fn record_approval(&self, open: &mut Open<'_>, approved: &Approved) {
        if !approved.on_screen {
            return;
        }
        open.touch();
        if approved.candidate.confirm == Confirm::Once {
            self.passkey_approvals
                .grant(open, &approved.candidate.passkey);
        }
    }
}

/// The passkey a pick approves, or why it approves none. A pick that is an
/// unlock is none: the one menu this reads has no line for one, and a line it
/// doesn't have is a denial, as an out-of-range one is.
fn approved_by(pick: Pick<'_>) -> Result<Approved, NotSigned> {
    match pick {
        Pick::Account(chosen) => Ok(Approved {
            candidate: chosen.clone(),
            on_screen: true,
        }),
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
        NotUnlocked::Declined(Declined::Cancelled) if lone => NotSigned::UnlockDismissed,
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

/// The line for a request that had passkeys to answer it and was not signed:
/// `warn` for one that was refused, and `debug`, without the site, for the
/// user's choice of another authenticator and for a dismissed password prompt,
/// which hand the request back to the browser, and for a requester that left,
/// which nobody decided. Never the account, the entry's title or the credential
/// id. `databases` are the ones
/// the request was about: the chosen passkey's, or all of those on offer,
/// candidates' and locked, when none was chosen.
fn log_not_signed(site: &str, databases: &[String], not_signed: &NotSigned) {
    match not_signed {
        NotSigned::AnotherAuthenticator => log::debug(format_args!(
            "passkey sign-in handed back: the user chose another authenticator"
        )),
        NotSigned::UnlockDismissed => log::debug(format_args!(
            "passkey sign-in handed back: the password prompt was dismissed"
        )),
        NotSigned::RequesterLeft => {
            log::debug(format_args!("passkey sign-in ended: its requester left"))
        }
        NotSigned::NoDisplay => log::debug(format_args!(
            "passkey sign-in ended: the screen is locked or the requester is off the desktop"
        )),
        refused => log::warn(format_args!(
            "passkey sign-in refused: {site} in {}, {refused}",
            named(databases)
        )),
    }
}

/// The line for a request whose passkey was chosen: `info` for a sign-in, with
/// how it was approved, which for one that asked nothing is the `confirm` that
/// said so, and as `log_not_signed` says for one the signature then refused.
fn log_signed(site: &str, approved: &Approved, outcome: &Result<SignedIn, NotSigned>) {
    let db = std::slice::from_ref(&approved.candidate.db);
    match outcome {
        Ok(_) => log::info(format_args!(
            "passkey sign-in signed: {site} in {}, {}",
            named(db),
            approved.words()
        )),
        Err(not_signed) => log_not_signed(site, db, not_signed),
    }
}

/// The notification for a sign-in to `site` with the passkey `approved` names.
/// Never the account, the entry's title or the credential id: the notification
/// says what the log does, the site and the database.
fn signed_notice(site: &str, approved: &Approved) -> Notice {
    Notice {
        kind: Kind::Passkey,
        headline: "Passkey used".to_string(),
        detail: format!(
            "Signed in to {} with a passkey in \"{}\", {}",
            shown_host(site, MAX_NOTIFIED_SITE_LEN),
            quoted(&approved.candidate.db, MAX_NOTIFIED_DATABASE_LEN),
            approved.words()
        ),
        approval: if approved.on_screen {
            Approval::Asked
        } else {
            Approval::NotAsked
        },
    }
}

/// The longest site and database name the notification shows.
const MAX_NOTIFIED_SITE_LEN: usize = 64;
const MAX_NOTIFIED_DATABASE_LEN: usize = 48;

/// `databases` as the log names them: each quoted, comma-separated.
fn named(databases: &[String]) -> String {
    databases
        .iter()
        .map(|name| format!("{name:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use crate::lock_cause::LockCause;
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use serde_json::json;
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    use super::*;
    use crate::cancel::CancelSource;
    use crate::clock::Moment;
    use crate::config::PasskeySettings;
    use crate::databases::testing::{PASSWORD, TestEntry};
    use crate::databases::{Begin, Databases, Unlocking};
    use crate::display_session::DisplaySession;
    use crate::frontends::browser::proto::{Request, Response};
    use crate::frontends::browser::testing::{
        Fixture, SESSION, origin, passkey_entry, passkey_fixture_confirming,
        passkey_fixture_overriding, requester_in, unlock_from_file,
    };
    use crate::passkeys::Algorithm;
    use crate::passkeys::testing::verifies;
    use crate::prompt::{PromptOutcome, Question, Step};
    use crate::transport::Departure;
    use uuid::Uuid;

    const CLIENT_DATA: &str = r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://github.com","crossOrigin":false}"#;

    fn request_at(origin_text: &str, top_text: &str, site: &str, allow: &[&[u8]]) -> SignInRequest {
        SignInRequest {
            origin: origin(origin_text),
            top_origin: origin(top_text),
            site: site.to_string(),
            allow: allow.iter().map(|id| id.to_vec()).collect(),
            challenge: vec![1, 2, 3],
            waiting: false,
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
        fixture_confirming(&[], personal, work, private)
    }

    /// Like [`fixture_with`], with the passkeys of each `(database, site,
    /// confirm)` approved as `confirm` says.
    fn fixture_confirming(
        confirms: &[(&str, &str, Confirm)],
        personal: Vec<TestEntry>,
        work: Vec<TestEntry>,
        private: Vec<TestEntry>,
    ) -> Fixture {
        holding(
            passkey_fixture_confirming(
                &[("personal", true), ("work", true), ("private", false)],
                confirms,
            ),
            personal,
            work,
            private,
        )
    }

    /// Like [`fixture_confirming`], with the settings of each `(database, site,
    /// settings)` as the override of that site in that database.
    fn fixture_overriding(
        overrides: &[(&str, &str, PasskeySettings)],
        personal: Vec<TestEntry>,
        work: Vec<TestEntry>,
        private: Vec<TestEntry>,
    ) -> Fixture {
        holding(
            passkey_fixture_overriding(
                &[("personal", true), ("work", true), ("private", false)],
                overrides,
            ),
            personal,
            work,
            private,
        )
    }

    /// `fx` with its three databases unlocked and holding the entries.
    fn holding(
        fx: Fixture,
        personal: Vec<TestEntry>,
        work: Vec<TestEntry>,
        private: Vec<TestEntry>,
    ) -> Fixture {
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
            let lines = fx.passkey_prompts.shown_lines().remove(0);
            assert_eq!(lines, ["Allow", "Use another authenticator", "Deny"]);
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
            assert_eq!(*assertion.credential_id, b"the-id");
            assert_eq!(*assertion.user_handle, b"user-handle");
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

            assert_eq!(*signed.credential_id, id.as_bytes());
            assert_eq!(
                fx.passkey_prompts.shown(),
                ["Sign in to github.com with which account?"]
            );
            let question = &fx.passkey_prompts.shown_questions()[0];
            let lines = fx.passkey_prompts.shown_lines().remove(0);
            assert_eq!(
                lines,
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

        assert_eq!(*signed.credential_id, b"second");
        let lines = fx.passkey_prompts.shown_lines().remove(0);
        assert_eq!(
            lines,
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

        assert_eq!(*signed.credential_id, b"alice-ci-id");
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
        let lines = fx.passkey_prompts.shown_lines().remove(0);
        assert_eq!(lines.len(), 22);
        assert_eq!(lines[0], "p00 [personal]");
        assert_eq!(lines[14], "p14 [personal]");
        assert_eq!(lines[15], "w00 [work]");
        assert_eq!(lines[19], "w04 [work]");
        assert_eq!(lines[20], "Use another authenticator");
        assert_eq!(lines[21], "Deny");
        assert_eq!(*signed.credential_id, b"w04");
        let data = serde_json::Value::Object(question.data.clone());
        assert_eq!(data["accounts"].as_array().map(Vec::len), Some(20));
    }

    /// A lock while the prompt is up ends it, and nothing is signed.
    #[test]
    fn a_lock_while_the_approval_is_up_refuses_the_sign_in() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let databases = Arc::clone(&fx.databases);
        fx.passkey_prompts.push(picked(0).while_up(move || {
            databases
                .lock("personal", LockCause::UserRequest)
                .expect("configured")
        }));

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
    }

    /// A prompt over several databases ends when any one of them locks.
    #[test]
    fn a_lock_of_any_database_in_the_prompt_ends_it() {
        for locked in ["personal", "work"] {
            let fx = fixture_with(vec![github("alice", "a")], vec![github("bob", "b")], vec![]);
            let databases = Arc::clone(&fx.databases);
            fx.passkey_prompts.push(picked(0).while_up(move || {
                databases
                    .lock(locked, LockCause::UserRequest)
                    .expect("configured")
            }));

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
                id: SESSION.into(),
                active: true,
            });
            databases.lock_all(LockCause::UserRequest);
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
        let (candidates, _) = fx.api.candidates("github.com", &[], false);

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
        fx.passkey_prompts.push(picked(0).while_up(move || {
            databases
                .lock("work", LockCause::UserRequest)
                .expect("configured")
        }));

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
        fx.passkey_prompts.push(picked(0).then(move || {
            databases
                .lock("personal", LockCause::UserRequest)
                .expect("configured")
        }));
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));

        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let databases = Arc::clone(&fx.databases);
        fx.passkey_prompts.push(picked(0).then(move || {
            databases.lock_all(LockCause::UserRequest);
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

    /// What a database holds can't make the prompt say something else: an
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

    /// Only the user's choice of another authenticator and a dismissed lone
    /// password prompt are not a refusal to the browser, and each reason says why
    /// in words of kpa's own.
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
            NotSigned::AnotherAuthenticator.to_string(),
            "the user chose another authenticator"
        );
        assert_eq!(
            NotSigned::UnlockDismissed.to_string(),
            "the password prompt was dismissed"
        );
        for handed_back in [NotSigned::AnotherAuthenticator, NotSigned::UnlockDismissed] {
            assert_eq!(Error::from(handed_back), Error::AnotherAuthenticator);
        }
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
        with_work_locked_confirming(&[], personal, work)
    }

    /// Like [`with_work_locked`], with the passkeys of each `(database, site,
    /// confirm)` approved as `confirm` says.
    fn with_work_locked_confirming(
        confirms: &[(&str, &str, Confirm)],
        personal: Vec<TestEntry>,
        work: Vec<TestEntry>,
    ) -> Fixture {
        let fx = fixture_confirming(confirms, personal, vec![], vec![]);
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
        assert_eq!(*signed.credential_id, b"work-id");
        assert!(verifies(
            Algorithm::Es256,
            &signed_bytes(&signed),
            &signed.signature
        ));
        assert!(!is_locked(&fx, "work"));
    }

    /// A locked database beside an unlocked candidate is one choice: a line
    /// for the account and one to unlock. The account is signed with, and the
    /// database stays locked, with no password prompt.
    #[test]
    fn a_locked_database_beside_a_candidate_is_one_choice_and_an_account_picked_signs() {
        let fx = with_work_locked(vec![github("alice", "id")], vec![github("bob", "work-id")]);
        fx.passkey_prompts.push(picked(0));

        let signed = sign_in(&fx, &request()).expect("signed");

        assert_eq!(*signed.credential_id, b"id");
        let question = &fx.passkey_prompts.shown_questions()[0];
        let lines = fx.passkey_prompts.shown_lines().remove(0);
        assert_eq!(
            question.message,
            "Sign in to github.com with which account?"
        );
        assert_eq!(
            lines,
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

    /// The line that unlocks the database raises its password prompt, and the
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

        assert_eq!(*signed.credential_id, b"work-id");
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

        assert_eq!(*signed.credential_id, b"ci-id");
        let question = &fx.passkey_prompts.shown_questions()[0];
        let lines = fx.passkey_prompts.shown_lines().remove(0);
        assert_eq!(
            lines,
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

        assert_eq!(*signed.credential_id, b"work-id");
        let first = &fx.passkey_prompts.shown_questions()[0];
        assert_eq!(first.message, "Sign in to github.com with which account?");
        assert_eq!(
            fx.passkey_prompts.shown_lines()[0],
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
    fn a_dismissed_lone_password_prompt_hands_the_request_back_and_any_other_end_refuses() {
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
        fx.databases
            .lock("work", LockCause::UserRequest)
            .expect("configured");
        fx.prompts.push(answer(PASSWORD));
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
        assert!(is_locked(&fx, "work"));

        let fx = with_work_locked(vec![], vec![github("alice", "id")]);
        let databases = Arc::clone(&fx.databases);
        fx.prompts.push(answer(PASSWORD).then(move || {
            databases
                .lock("work", LockCause::UserRequest)
                .expect("configured")
        }));
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
        assert!(is_locked(&fx, "work"));
        assert!(fx.passkey_prompts.shown().is_empty());
    }

    /// A lock of the database while its password prompt is up ends the prompt.
    #[test]
    fn a_lock_while_the_password_prompt_is_up_ends_it() {
        let fx = with_work_locked(vec![], vec![github("alice", "id")]);
        let databases = Arc::clone(&fx.databases);
        fx.prompts.push(answer(PASSWORD).while_up(move || {
            databases
                .lock("work", LockCause::UserRequest)
                .expect("configured")
        }));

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
        fx.passkey_prompts.push(picked(1).while_up(move || {
            databases
                .lock("personal", LockCause::UserRequest)
                .expect("configured")
        }));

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
                id: SESSION.into(),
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
    fn a_requester_off_the_desktop_gets_no_password_prompt() {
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
        fx.databases
            .lock("work", LockCause::UserRequest)
            .expect("configured");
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
        fx.databases
            .lock("work", LockCause::UserRequest)
            .expect("configured");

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

        assert_eq!(*signed.credential_id, b"work-id");
        assert!(fx.prompts.shown().is_empty());
    }

    /// A requester that leaves while the password prompt is up leaves it up
    /// (`docs/browser.md` § 7.5): what the user types goes to it, and the
    /// requester has no say in where. The password unlocks, and nothing is
    /// asked or signed after it.
    #[test]
    fn a_requester_that_leaves_while_the_password_prompt_is_up_leaves_it_up() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let requester = CancelSource::new();
        let left = requester.token();
        let seen = left.clone();
        fx.prompts.push(answer(PASSWORD).while_up(move || {
            drop(requester);
            assert!(seen.is_cancelled(), "the requester left");
            // The answer comes after the departure.
            std::thread::sleep(Duration::from_millis(50));
        }));

        let outcome = fx
            .api
            .passkey_sign_in(&request(), &requester_in(true), || left);

        assert_eq!(outcome.err(), Some(Error::Refused));
        assert!(!is_locked(&fx, "work"), "the password unlocked");
        assert!(fx.passkey_prompts.shown().is_empty());
        assert!(!fx.databases.unlock_in_progress("work"));
    }

    /// A prompt up is ended by the lock of its database, as before.
    #[test]
    fn a_lock_ends_the_password_prompt_of_a_requester_that_left() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let requester = CancelSource::new();
        let left = requester.token();
        let databases = Arc::clone(&fx.databases);
        fx.prompts.push(
            answer(PASSWORD)
                .while_up(move || {
                    drop(requester);
                    databases.lock_all(LockCause::UserRequest);
                })
                .until_cancelled(),
        );

        let outcome = fx
            .api
            .passkey_sign_in(&request(), &requester_in(true), || left);

        assert_eq!(outcome.err(), Some(Error::Refused));
        assert!(is_locked(&fx, "work"));
    }

    /// A password typed as the requester leaves does unlock: the user typed
    /// it, and the key derivation can't be undone. The sign-in stops there,
    /// with no confirm prompt and nothing signed.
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

    /// A requester that has left before its turn comes never gets the password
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
        fx.passkey_prompts.push(picked(0).then(move || {
            databases
                .lock("work", LockCause::UserRequest)
                .expect("configured")
        }));

        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
    }

    /// The approval after the unlock ends with a lock of the database it is
    /// for, and the user's choice of another authenticator there is handed back.
    #[test]
    fn the_approval_after_an_unlock_can_be_ended_or_handed_back() {
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let databases = Arc::clone(&fx.databases);
        fx.prompts.push(answer(PASSWORD));
        fx.passkey_prompts.push(picked(0).while_up(move || {
            databases
                .lock("work", LockCause::UserRequest)
                .expect("configured")
        }));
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
        let (candidates, _) = fx.api.candidates("github.com", &[], false);

        assert_eq!(
            databases_of(&candidates, &["work".to_string()]),
            ["personal", "work"]
        );
        assert_eq!(databases_of(&[], &[]), Vec::<String>::new());
    }

    /// What `chosen` brings back for a request for `github.com` when `left` is
    /// the token of the requester, for the tests that look at why nothing was
    /// chosen, which the answer to the browser doesn't say.
    fn chosen_by(fx: &Fixture, left: CancelToken) -> Result<Approved, NotSigned> {
        let (candidates, locked) = fx.api.candidates("github.com", &[], false);
        let unlockable = fx
            .api
            .locked_on_offer(locked, "github.com", &[], &candidates);
        fx.api.chosen(
            &request(),
            &candidates,
            &unlockable,
            &requester_in(true),
            || left,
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
        fx.passkey_prompts.push(picked(0).while_up(move || {
            databases
                .lock("work", LockCause::UserRequest)
                .expect("configured")
        }));

        let outcome = chosen_by(&fx, CancelToken::any(&[]));

        assert!(
            matches!(outcome, Err(NotSigned::NotApproved(Declined::Interrupted))),
            "{outcome:?}"
        );
        assert_eq!(fx.passkey_prompts.shown().len(), 1);
    }

    /// A requester that leaves while the password prompt is up is said to have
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
        let outcome = chosen_by(&fx, left);
        assert!(
            matches!(outcome, Err(NotSigned::RequesterLeft)),
            "{outcome:?}"
        );

        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        let requester = CancelSource::new();
        let left = requester.token();
        fx.prompts
            .push(Step::new(PromptOutcome::Cancelled).then(move || drop(requester)));
        let outcome = chosen_by(&fx, left);
        assert!(
            matches!(outcome, Err(NotSigned::RequesterLeft)),
            "{outcome:?}"
        );

        // The same dismissal, from a requester that stays, hands it back.
        let fx = with_work_locked(vec![], vec![github("alice", "work-id")]);
        fx.prompts.push(Step::new(PromptOutcome::Cancelled));
        let outcome = chosen_by(&fx, CancelToken::any(&[]));
        assert!(
            matches!(outcome, Err(NotSigned::UnlockDismissed)),
            "{outcome:?}"
        );
    }

    /// Only a dismissed first prompt, which is a password prompt alone, hands
    /// the request back: every other end, and any end of an unlock the user
    /// chose, is a refusal.
    #[test]
    fn only_a_dismissed_lone_password_prompt_is_another_authenticator() {
        let cancelled = || NotUnlocked::Declined(Declined::Cancelled);
        assert!(matches!(
            unlock_ended(cancelled(), true),
            NotSigned::UnlockDismissed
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

    // `confirm`: whether a sign-in with one passkey asks (`docs/browser.md` § 8).

    /// `personal`, whose passkeys for `github.com` are approved as `confirm`
    /// says, and which holds `entries`.
    fn confirming(confirm: Confirm, entries: Vec<TestEntry>) -> Fixture {
        fixture_confirming(
            &[("personal", "github.com", confirm)],
            entries,
            vec![],
            vec![],
        )
    }

    /// Like [`confirming`], with `personal` unlocked from its file, so that
    /// another unlock of it ([`Fixture::unlock`]) finds the same passkeys.
    fn confirming_from_its_file(confirm: Confirm, entries: Vec<TestEntry>) -> Fixture {
        let fx = passkey_fixture_confirming(
            &[("personal", true), ("work", true), ("private", false)],
            &[("personal", "github.com", confirm)],
        );
        fx.unlock_file_holding("personal", entries);
        fx.databases.install_for_test("work", vec![]);
        fx
    }

    /// A lock of `personal`, then an unlock of its file.
    fn lock_and_unlock_again(fx: &Fixture) {
        fx.databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured");
        fx.unlock("personal");
    }

    /// Whatever `confirm` says, a request answered with an assertion has the
    /// five parts and a signature that verifies, and `"never"` signs without
    /// asking.
    #[test]
    fn a_site_that_never_asks_is_signed_in_with_no_prompt_for_each_algorithm() {
        for algorithm in [Algorithm::Es256, Algorithm::EdDsa, Algorithm::Rs256] {
            let fx = confirming(
                Confirm::Never,
                vec![passkey_entry("alice", "github.com", "the-id", algorithm)],
            );

            let signed = sign_in(&fx, &request()).expect("signed");

            assert!(fx.passkey_prompts.shown().is_empty());
            assert_eq!(signed.client_data, CLIENT_DATA.as_bytes());
            assert_eq!(*signed.credential_id, b"the-id");
            assert_eq!(*signed.user_handle, b"user-handle");
            assert_eq!(
                signed.authenticator_data[..32],
                Sha256::digest(b"github.com")[..]
            );
            assert!(
                verifies(algorithm, &signed_bytes(&signed), &signed.signature),
                "{algorithm}"
            );
        }
    }

    /// `"always"`, set or not, asks every time.
    #[test]
    fn a_site_that_always_asks_asks_every_time() {
        for fx in [
            fixture_with(vec![github("alice", "id")], vec![], vec![]),
            confirming(Confirm::Always, vec![github("alice", "id")]),
        ] {
            fx.passkey_prompts.push(picked(0));
            fx.passkey_prompts.push(picked(0));

            sign_in(&fx, &request()).expect("signed");
            sign_in(&fx, &request()).expect("signed again");

            assert_eq!(fx.passkey_prompts.shown().len(), 2);
        }
    }

    /// `"once"` asks the first time, and then the approval holds.
    #[test]
    fn a_site_that_asks_once_asks_the_first_time_and_signs_with_no_prompt_after() {
        let fx = confirming(Confirm::Once, vec![github("alice", "id")]);
        fx.passkey_prompts.push(picked(0));

        sign_in(&fx, &request()).expect("signed");
        assert_eq!(fx.passkey_prompts.shown().len(), 1);

        let signed = sign_in(&fx, &request()).expect("signed with no prompt");
        sign_in(&fx, &request()).expect("signed with no prompt again");
        assert_eq!(fx.passkey_prompts.shown().len(), 1);
        assert!(verifies(
            Algorithm::Es256,
            &signed_bytes(&signed),
            &signed.signature
        ));
    }

    /// Only an `Allow` is an approval: a refusal, another authenticator and a
    /// prompt that failed keep nothing, and the next sign-in asks.
    #[test]
    fn a_site_that_asks_once_keeps_nothing_of_an_approval_that_was_not_given() {
        let fx = confirming(Confirm::Once, vec![github("alice", "id")]);
        for step in [
            picked(2),
            picked(1),
            Step::new(PromptOutcome::TimedOut),
            Step::fails(),
        ] {
            fx.passkey_prompts.push(step);
            assert!(sign_in(&fx, &request()).is_err());
        }
        assert_eq!(fx.passkey_prompts.shown().len(), 4);

        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &request()).expect("signed");
        assert_eq!(fx.passkey_prompts.shown().len(), 5);

        sign_in(&fx, &request()).expect("signed with no prompt");
        assert_eq!(fx.passkey_prompts.shown().len(), 5);
    }

    /// An approval is for the passkey approved, not for the site's others, and
    /// not for another site.
    #[test]
    fn an_approval_under_once_is_for_one_passkey_of_one_site() {
        let fx = fixture_confirming(
            &[
                ("personal", "github.com", Confirm::Once),
                ("personal", "example.org", Confirm::Once),
            ],
            vec![
                github("alice", "id-a"),
                github("alice-ci", "id-b"),
                passkey_entry("carol", "example.org", "id-c", Algorithm::Es256),
            ],
            vec![],
            vec![],
        );
        let only = |site: &str, id: &[u8]| {
            request_at(
                &format!("https://{site}"),
                &format!("https://{site}"),
                site,
                &[id],
            )
        };
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &only("github.com", b"id-a")).expect("signed");
        assert_eq!(fx.passkey_prompts.shown().len(), 1);

        sign_in(&fx, &only("github.com", b"id-a")).expect("signed with no prompt");
        assert_eq!(fx.passkey_prompts.shown().len(), 1);

        // Another passkey of the site asks, and so does another site's.
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &only("github.com", b"id-b")).expect("signed");
        assert_eq!(fx.passkey_prompts.shown().len(), 2);
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &only("example.org", b"id-c")).expect("signed");
        assert_eq!(fx.passkey_prompts.shown().len(), 3);
    }

    /// A site with no override of its own is `"always"`, whatever another
    /// site's override says.
    #[test]
    fn a_site_that_has_no_override_asks_every_time() {
        let fx = fixture_confirming(
            &[("personal", "github.com", Confirm::Never)],
            vec![passkey_entry(
                "carol",
                "example.org",
                "id-c",
                Algorithm::Es256,
            )],
            vec![],
            vec![],
        );
        let example = request_at(
            "https://example.org",
            "https://example.org",
            "example.org",
            &[],
        );
        fx.passkey_prompts.push(picked(0));
        fx.passkey_prompts.push(picked(0));

        sign_in(&fx, &example).expect("signed");
        sign_in(&fx, &example).expect("signed");

        assert_eq!(fx.passkey_prompts.shown().len(), 2);
    }

    /// A pick from the account prompt is an approval too: with `"once"` it is
    /// kept for the passkey picked, and for it alone.
    #[test]
    fn an_account_picked_from_the_prompt_is_kept_under_once() {
        let fx = confirming(
            Confirm::Once,
            vec![github("alice", "id-a"), github("alice-ci", "id-b")],
        );
        let only = |id: &[u8]| {
            request_at(
                "https://github.com",
                "https://github.com",
                "github.com",
                &[id],
            )
        };
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &request()).expect("signed");
        assert_eq!(
            fx.passkey_prompts.shown(),
            ["Sign in to github.com with which account?"]
        );

        sign_in(&fx, &only(b"id-a")).expect("signed with no prompt");
        assert_eq!(fx.passkey_prompts.shown().len(), 1);

        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &only(b"id-b")).expect("signed");
        assert_eq!(fx.passkey_prompts.shown().len(), 2);
    }

    /// The approval ends with the lock of its database: after a lock and an
    /// unlock of the same file, whose passkey is the same one, the sign-in
    /// asks. A lock of another database leaves it.
    #[test]
    fn an_approval_under_once_ends_with_the_lock_of_its_database() {
        let fx = confirming_from_its_file(Confirm::Once, vec![github("alice", "id")]);
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &request()).expect("signed");
        sign_in(&fx, &request()).expect("signed with no prompt");
        assert_eq!(fx.passkey_prompts.shown().len(), 1);

        fx.databases
            .lock("work", LockCause::UserRequest)
            .expect("configured");
        sign_in(&fx, &request()).expect("signed with no prompt");
        assert_eq!(fx.passkey_prompts.shown().len(), 1);

        lock_and_unlock_again(&fx);
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &request()).expect("signed");
        assert_eq!(fx.passkey_prompts.shown().len(), 2);
        sign_in(&fx, &request()).expect("signed with no prompt");
        assert_eq!(fx.passkey_prompts.shown().len(), 2);
    }

    /// A lock and an unlock after the user answered, before the signature, refuse
    /// the sign-in, and the approval is not kept in the unlock it was not given
    /// in: the next sign-in asks.
    #[test]
    fn an_approval_that_comes_as_its_database_is_locked_and_unlocked_is_not_kept() {
        let fx = confirming_from_its_file(Confirm::Once, vec![github("alice", "id")]);
        let databases = Arc::clone(&fx.databases);
        fx.passkey_prompts.push(picked(0).then(move || {
            databases
                .lock("personal", LockCause::UserRequest)
                .expect("configured");
            unlock_from_file(&databases, "personal");
        }));
        assert_eq!(sign_in(&fx, &request()).err(), Some(Error::Refused));
        assert!(!fx.api.candidates("github.com", &[], false).0[0].approved_earlier);

        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &request()).expect("signed");
        assert_eq!(fx.passkey_prompts.shown().len(), 2);
    }

    /// Several passkeys are a choice, and a choice is always asked, whatever
    /// each one's `confirm` says, and with `"once"` whether or not one of them
    /// was approved.
    #[test]
    fn several_passkeys_are_asked_whatever_their_confirm() {
        for confirm in [Confirm::Never, Confirm::Once, Confirm::Always] {
            let fx = confirming(
                confirm,
                vec![github("alice", "id-a"), github("alice-ci", "id-b")],
            );
            fx.passkey_prompts.push(picked(0));
            fx.passkey_prompts.push(picked(1));

            sign_in(&fx, &request()).expect("signed");
            sign_in(&fx, &request()).expect("signed");

            assert_eq!(
                fx.passkey_prompts.shown(),
                [
                    "Sign in to github.com with which account?",
                    "Sign in to github.com with which account?"
                ],
                "{confirm}"
            );
        }
    }

    /// A passkey approved under `"once"` beside another is still a choice: the
    /// approval is for signing in with it alone, and the user is asked which.
    #[test]
    fn an_approved_passkey_beside_another_is_still_asked_about() {
        let fx = confirming(
            Confirm::Once,
            vec![github("alice", "id-a"), github("alice-ci", "id-b")],
        );
        let only_a = request_at(
            "https://github.com",
            "https://github.com",
            "github.com",
            &[b"id-a"],
        );
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &only_a).expect("signed");
        sign_in(&fx, &only_a).expect("signed with no prompt");
        assert_eq!(fx.passkey_prompts.shown().len(), 1);

        fx.passkey_prompts.push(picked(1));
        let signed = sign_in(&fx, &request()).expect("signed");

        assert_eq!(*signed.credential_id, b"id-b");
        assert_eq!(
            fx.passkey_prompts.shown()[1],
            "Sign in to github.com with which account?"
        );
    }

    /// An allow list that leaves one passkey leaves a passkey that is alone,
    /// and its `confirm` applies.
    #[test]
    fn an_allow_list_that_leaves_one_passkey_leaves_its_confirm_to_apply() {
        let fx = confirming(
            Confirm::Never,
            vec![github("alice", "id-a"), github("alice-ci", "id-b")],
        );
        let allowing = request_at(
            "https://github.com",
            "https://github.com",
            "github.com",
            &[b"id-b"],
        );

        let signed = sign_in(&fx, &allowing).expect("signed with no prompt");

        assert_eq!(*signed.credential_id, b"id-b");
        assert!(fx.passkey_prompts.shown().is_empty());
    }

    /// A locked database on offer is a choice too: it makes a passkey whose
    /// site never asks go to the account prompt, which has the unlock line.
    #[test]
    fn a_locked_database_on_offer_makes_a_site_that_never_asks_ask() {
        let fx = with_work_locked_confirming(
            &[("personal", "github.com", Confirm::Never)],
            vec![github("alice", "id")],
            vec![github("bob", "work-id")],
        );
        fx.passkey_prompts.push(picked(0));

        let signed = sign_in(&fx, &request()).expect("signed");

        assert_eq!(*signed.credential_id, b"id");
        let lines = fx.passkey_prompts.shown_lines().remove(0);
        assert_eq!(
            lines,
            [
                "alice [personal]",
                "Unlock work",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert!(is_locked(&fx, "work"));
    }

    /// After an unlock on demand `confirm` applies as for an unlocked database:
    /// the unlock approved nothing, so `"never"` signs as soon as the password
    /// is typed and `"once"` and `"always"` ask.
    #[test]
    fn after_an_unlock_on_demand_confirm_applies_as_for_an_unlocked_database() {
        for (confirm, asks) in [
            (Confirm::Never, false),
            (Confirm::Once, true),
            (Confirm::Always, true),
        ] {
            let fx = with_work_locked_confirming(
                &[("work", "github.com", confirm)],
                vec![],
                vec![github("alice", "work-id")],
            );
            fx.prompts.push(answer(PASSWORD));
            if asks {
                fx.passkey_prompts.push(picked(0));
            }

            let signed = sign_in(&fx, &request()).expect("signed");

            assert_eq!(*signed.credential_id, b"work-id", "{confirm}");
            assert_eq!(
                fx.prompts.shown(),
                ["Unlock database work to sign in to github.com?"]
            );
            assert_eq!(
                fx.passkey_prompts.shown(),
                if asks {
                    vec![r#"Approve sign-in to github.com as "alice"?"#]
                } else {
                    vec![]
                },
                "{confirm}"
            );
            assert!(!is_locked(&fx, "work"));
        }
    }

    /// What an unlock on demand leaves is a decision that says whether the user
    /// was asked about the passkey, and the log says it in the words of the
    /// `confirm`: the password approved nothing, so only `"never"` is not asked.
    #[test]
    fn after_an_unlock_on_demand_the_decision_says_whether_the_user_was_asked() {
        for (confirm, on_screen, words) in [
            (Confirm::Never, false, r#"not asked (confirm = "never")"#),
            (Confirm::Once, true, "approved on screen"),
            (Confirm::Always, true, "approved on screen"),
        ] {
            let fx = with_work_locked_confirming(
                &[("work", "github.com", confirm)],
                vec![],
                vec![github("alice", "work-id")],
            );
            fx.prompts.push(answer(PASSWORD));
            if on_screen {
                fx.passkey_prompts.push(picked(0));
            }

            let approved = chosen_by(&fx, CancelToken::any(&[])).expect("chosen");

            assert_eq!(approved.on_screen, on_screen, "{confirm}");
            assert_eq!(approved.words(), words, "{confirm}");
            assert_eq!(approved.candidate.db, "work");
        }
    }

    /// The approval given after an unlock on demand is kept for the unlock it
    /// was given in, under `"once"`.
    #[test]
    fn the_approval_after_an_unlock_on_demand_is_kept_under_once() {
        let fx = with_work_locked_confirming(
            &[("work", "github.com", Confirm::Once)],
            vec![],
            vec![github("alice", "work-id")],
        );
        fx.prompts.push(answer(PASSWORD));
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &request()).expect("signed");

        sign_in(&fx, &request()).expect("signed with no prompt");

        assert_eq!(fx.prompts.shown().len(), 1);
        assert_eq!(fx.passkey_prompts.shown().len(), 1);
    }

    /// A dismissed password prompt that was the first question is still
    /// `another_authenticator` whatever the site's `confirm` says, and one
    /// dismissed after the user picked its line is still a refusal.
    #[test]
    fn dismissing_an_unlock_is_the_same_whatever_confirm_says() {
        for confirm in [Confirm::Always, Confirm::Once, Confirm::Never] {
            let fx = with_work_locked_confirming(
                &[("work", "github.com", confirm)],
                vec![],
                vec![github("alice", "work-id")],
            );
            fx.prompts.push(Step::new(PromptOutcome::Cancelled));
            assert_eq!(
                sign_in(&fx, &request()).err(),
                Some(Error::AnotherAuthenticator),
                "{confirm}"
            );
            assert!(fx.passkey_prompts.shown().is_empty());

            let fx = with_work_locked_confirming(
                &[
                    ("personal", "github.com", confirm),
                    ("work", "github.com", confirm),
                ],
                vec![github("alice", "id")],
                vec![github("bob", "work-id")],
            );
            fx.passkey_prompts.push(picked(1));
            fx.prompts.push(Step::new(PromptOutcome::Cancelled));
            assert_eq!(
                sign_in(&fx, &request()).err(),
                Some(Error::Refused),
                "{confirm}"
            );
        }
    }

    /// A sign-in the user was asked about is activity; one that asked nothing
    /// is not, whether `"never"`, or `"once"` and approved already.
    #[test]
    fn only_a_sign_in_that_asked_is_activity() {
        let at = Moment::now() + Duration::from_secs(60);

        let fx = confirming(Confirm::Never, vec![github("alice", "id")]);
        let before = idle_left(&fx, at);
        std::thread::sleep(Duration::from_millis(5));
        sign_in(&fx, &request()).expect("signed");
        assert_eq!(idle_left(&fx, at), before);

        let fx = confirming(Confirm::Once, vec![github("alice", "id")]);
        let before = idle_left(&fx, at);
        std::thread::sleep(Duration::from_millis(5));
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &request()).expect("signed");
        let asked = idle_left(&fx, at);
        assert!(asked > before);
        std::thread::sleep(Duration::from_millis(5));
        sign_in(&fx, &request()).expect("signed with no prompt");
        assert_eq!(idle_left(&fx, at), asked);
    }

    /// A requester is watched only for a prompt to end, and a sign-in that
    /// asks nothing has none: the token is never made, whether the site never
    /// asks or has been approved already, and so a requester that has left is
    /// signed for all the same.
    #[test]
    fn a_sign_in_that_asks_nothing_watches_no_requester() {
        let asked_for = std::cell::Cell::new(0);
        let watch = || {
            asked_for.set(asked_for.get() + 1);
            CancelToken::any(&[])
        };

        let never = confirming(Confirm::Never, vec![github("alice", "id")]);
        assert!(
            never
                .api
                .passkey_sign_in(&request(), &requester_in(true), watch)
                .is_ok()
        );
        assert_eq!(asked_for.get(), 0);

        let once = confirming(Confirm::Once, vec![github("alice", "id")]);
        once.passkey_prompts.push(picked(0));
        assert!(
            once.api
                .passkey_sign_in(&request(), &requester_in(true), watch)
                .is_ok()
        );
        assert_eq!(asked_for.get(), 1);
        assert!(
            once.api
                .passkey_sign_in(&request(), &requester_in(true), watch)
                .is_ok()
        );
        assert_eq!(asked_for.get(), 1);
    }

    /// The gate comes first, for a site that never asks as for any: a request
    /// off the desktop is `no_display`, and nothing is signed.
    #[test]
    fn a_site_that_never_asks_is_not_signed_for_a_requester_off_the_desktop() {
        let fx = confirming(Confirm::Never, vec![github("alice", "id")]);
        let (_requester, connection) = UnixStream::pair().expect("a pair");
        let departure = Departure::new(&connection);

        let response = fx.api.handle(
            &Request::PasskeySignIn(request()),
            &requester_in(false),
            &departure,
        );

        assert_eq!(response, Response::Error(Error::NoDisplay));
        assert!(fx.passkey_prompts.shown().is_empty());
    }

    /// A silent decision is checked at the signature like any other: a lock
    /// between the two refuses it, and so does a lock followed by an unlock,
    /// which leaves a database that can be read, and an unlock the decision was
    /// not made in. The decision under an approval `"once"` kept is one of
    /// them: the approval ended with the lock, and the new unlock has none.
    #[test]
    fn a_lock_between_a_silent_decision_and_the_signature_refuses_it() {
        let fx = confirming(Confirm::Never, vec![github("alice", "id")]);
        let approved = chosen_by(&fx, CancelToken::any(&[])).expect("chosen");
        assert!(!approved.on_screen);

        fx.databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured");

        let outcome = fx.api.signed(&approved, client_data());
        assert!(matches!(outcome, Err(NotSigned::Locked)));
    }

    #[test]
    fn a_lock_and_an_unlock_between_a_silent_decision_and_the_signature_refuse_it() {
        for confirm in [Confirm::Never, Confirm::Once] {
            let fx = confirming_from_its_file(confirm, vec![github("alice", "id")]);
            if confirm == Confirm::Once {
                fx.passkey_prompts.push(picked(0));
                sign_in(&fx, &request()).expect("approved the first time");
            }
            let approved = chosen_by(&fx, CancelToken::any(&[])).expect("chosen");
            assert!(!approved.on_screen, "{confirm}");

            lock_and_unlock_again(&fx);

            let outcome = fx.api.signed(&approved, client_data());
            assert!(
                matches!(outcome, Err(NotSigned::Locked)),
                "{confirm}: {outcome:?}"
            );
            // The new unlock holds no approval, and nothing was signed in it.
            assert!(!fx.api.candidates("github.com", &[], false).0[0].approved_earlier);
        }
    }

    fn client_data() -> ClientData {
        ClientData::new(&[1, 2, 3], &origin("https://github.com"))
    }

    /// The first passkey of `fx`'s `github.com` as an approval with `confirm`
    /// and `on_screen`.
    fn approval(fx: &Fixture, confirm: Confirm, on_screen: bool) -> Approved {
        let mut candidate = fx.api.candidates("github.com", &[], false).0.remove(0);
        candidate.confirm = confirm;
        Approved {
            candidate,
            on_screen,
        }
    }

    fn is_kept(fx: &Fixture, approved: &Approved) -> bool {
        let open = fx.databases.open("personal").expect("unlocked");
        fx.api
            .passkey_approvals
            .holds(&open, &approved.candidate.passkey)
    }

    /// What a signed sign-in leaves: an answered one is activity, and kept if
    /// its `confirm` is `"once"`; one that asked nothing leaves nothing; and a
    /// signature that failed leaves nothing either.
    #[test]
    fn what_a_signed_sign_in_leaves_in_the_database() {
        let at = Moment::now() + Duration::from_secs(60);
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let before = idle_left(&fx, at);

        for (confirm, on_screen, kept, activity) in [
            (Confirm::Once, false, false, false),
            (Confirm::Never, false, false, false),
            (Confirm::Always, true, false, true),
            (Confirm::Never, true, false, true),
            (Confirm::Once, true, true, true),
        ] {
            let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
            let approved = approval(&fx, confirm, on_screen);
            let before = idle_left(&fx, at);
            std::thread::sleep(Duration::from_millis(5));

            fx.api.signed(&approved, client_data()).expect("signed");

            assert_eq!(
                is_kept(&fx, &approved),
                kept,
                "{confirm} on screen: {on_screen}"
            );
            assert_eq!(
                idle_left(&fx, at) > before,
                activity,
                "{confirm} on screen: {on_screen}"
            );
        }

        // A passkey whose entry is gone can't sign: nothing is kept or touched.
        std::thread::sleep(Duration::from_millis(5));
        let mut approved = approval(&fx, Confirm::Once, true);
        approved.candidate.passkey.entry = Uuid::new_v4();
        let outcome = fx.api.signed(&approved, client_data());
        assert!(matches!(outcome, Err(NotSigned::SigningFailed)));
        assert!(!is_kept(&fx, &approved));
        assert_eq!(idle_left(&fx, at), before);
    }

    /// The log says how a sign-in was approved, in words that are the config's
    /// and nothing of the database's.
    #[test]
    fn the_log_says_how_a_sign_in_was_approved() {
        let fx = fixture_with(vec![github("alice", "id")], vec![], vec![]);
        let approval = |confirm, on_screen| approval(&fx, confirm, on_screen);

        assert_eq!(
            approval(Confirm::Always, true).words(),
            "approved on screen"
        );
        assert_eq!(approval(Confirm::Once, true).words(), "approved on screen");
        assert_eq!(
            approval(Confirm::Never, false).words(),
            r#"not asked (confirm = "never")"#
        );
        assert_eq!(
            approval(Confirm::Once, false).words(),
            r#"not asked (confirm = "once")"#
        );
    }

    // `autofill`: a page that waits for a passkey (`docs/browser.md` § 6.5, § 8).

    /// A sign-in to `github.com` from a page that waits for a passkey.
    fn waiting() -> SignInRequest {
        SignInRequest {
            waiting: true,
            ..request()
        }
    }

    /// What `github.com`'s override says when it sets `autofill` and `confirm`.
    fn autofill(confirm: Confirm) -> PasskeySettings {
        PasskeySettings {
            confirm,
            autofill: true,
        }
    }

    /// A page that waits is asked as a button's request is, in a prompt that
    /// has no line to hand the request back: the second line is a `Deny`.
    #[test]
    fn a_page_that_waits_is_asked_with_no_line_to_hand_the_request_back() {
        let fx = fixture_overriding(
            &[("personal", "github.com", autofill(Confirm::Always))],
            vec![github("alice", "id")],
            vec![],
            vec![],
        );
        fx.passkey_prompts.push(picked(0));
        fx.passkey_prompts.push(picked(0));

        let signed = sign_in(&fx, &waiting()).expect("signed");
        sign_in(&fx, &request()).expect("signed for a button");

        assert_eq!(*signed.credential_id, b"id");
        assert!(verifies(
            Algorithm::Es256,
            &signed_bytes(&signed),
            &signed.signature
        ));
        let questions = fx.passkey_prompts.shown_questions();
        assert_eq!(
            questions[0].message,
            r#"Approve sign-in to github.com as "alice"?"#
        );
        let lines = fx.passkey_prompts.shown_lines();
        assert_eq!(lines[0], ["Allow", "Deny"]);
        assert_eq!(questions[1].message, questions[0].message);
        assert_eq!(data_of(&questions[1]), data_of(&questions[0]));
        assert_eq!(lines[1], ["Allow", "Use another authenticator", "Deny"]);
    }

    /// A `Deny` of a page that waits is a refusal, and so is any other end of
    /// the prompt, and nothing is kept: the next request asks again.
    #[test]
    fn a_deny_of_a_page_that_waits_is_a_refusal_and_the_next_one_asks_again() {
        let fx = fixture_overriding(
            &[("personal", "github.com", autofill(Confirm::Once))],
            vec![github("alice", "id")],
            vec![],
            vec![],
        );
        for step in [
            picked(1),
            picked(2),
            picked(usize::MAX),
            Step::new(PromptOutcome::Cancelled),
            Step::new(PromptOutcome::TimedOut),
            Step::fails(),
        ] {
            fx.passkey_prompts.push(step);
            assert_eq!(sign_in(&fx, &waiting()).err(), Some(Error::Refused));
        }
        fx.passkey_prompts.push(picked(0));

        sign_in(&fx, &waiting()).expect("signed");

        assert_eq!(fx.passkey_prompts.shown().len(), 7);
    }

    /// Without `autofill` for its site nothing answers a page that waits: the
    /// request is `not_found` and nothing is asked or unlocked, whatever
    /// `confirm` says, and whatever a locked database's cache holds. A button's
    /// request for the same site is answered as it is without any override.
    #[test]
    fn a_page_that_waits_is_not_answered_for_a_site_without_autofill() {
        let never = PasskeySettings {
            confirm: Confirm::Never,
            autofill: false,
        };
        for overrides in [
            vec![],
            vec![("personal", "github.com", never)],
            vec![("personal", "example.org", autofill(Confirm::Never))],
            vec![
                ("personal", "github.com", never),
                ("work", "github.com", never),
            ],
        ] {
            let fx = with_work_locked_overriding(
                &overrides,
                vec![github("alice", "id")],
                vec![github("bob", "work-id")],
            );

            assert_eq!(sign_in(&fx, &waiting()).err(), Some(Error::NoPasskey));

            assert!(fx.passkey_prompts.shown().is_empty());
            assert!(fx.prompts.shown().is_empty());
            assert!(is_locked(&fx, "work"));
        }
    }

    /// Of two databases that hold a passkey for the site, the one that sets
    /// `autofill` answers a page that waits, alone: its one passkey is
    /// approved, as `confirm` says, with the other database named nowhere.
    #[test]
    fn a_page_that_waits_is_answered_by_the_database_that_autofills_its_site() {
        let fx = fixture_overriding(
            &[("work", "github.com", autofill(Confirm::Always))],
            vec![github("alice", "personal-id")],
            vec![github("bob", "work-id")],
            vec![],
        );
        fx.passkey_prompts.push(picked(0));

        let signed = sign_in(&fx, &waiting()).expect("signed");

        assert_eq!(*signed.credential_id, b"work-id");
        let question = &fx.passkey_prompts.shown_questions()[0];
        assert_eq!(
            question.message,
            r#"Approve sign-in to github.com as "bob"?"#
        );
        assert_eq!(
            data_of(question)["accounts"],
            json!([{"name": "bob", "database": "work"}])
        );

        // Each database that sets it adds its passkeys to the choice, which
        // ends with a `Deny` alone.
        let fx = fixture_overriding(
            &[
                ("personal", "github.com", autofill(Confirm::Never)),
                ("work", "github.com", autofill(Confirm::Always)),
            ],
            vec![github("alice", "personal-id")],
            vec![github("bob", "work-id")],
            vec![],
        );
        fx.passkey_prompts.push(picked(1));

        let signed = sign_in(&fx, &waiting()).expect("signed");

        assert_eq!(*signed.credential_id, b"work-id");
        assert_eq!(
            fx.passkey_prompts.shown_lines()[0],
            ["alice [personal]", "bob [work]", "Deny"]
        );
    }

    /// `confirm` is the one rule for a page that waits, as for a button: every
    /// time for `"always"`, the first for `"once"`, none for `"never"`, which
    /// signs with no prompt and is no activity.
    #[test]
    fn a_page_that_waits_is_approved_as_confirm_says() {
        for (confirm, prompts) in [
            (Confirm::Always, 2),
            (Confirm::Once, 1),
            (Confirm::Never, 0),
        ] {
            let fx = fixture_overriding(
                &[("personal", "github.com", autofill(confirm))],
                vec![github("alice", "id")],
                vec![],
                vec![],
            );
            fx.passkey_prompts.push(picked(0));
            fx.passkey_prompts.push(picked(0));
            let at = Moment::now() + Duration::from_secs(60);
            let before = idle_left(&fx, at);
            std::thread::sleep(Duration::from_millis(5));

            sign_in(&fx, &waiting()).expect("signed");
            sign_in(&fx, &waiting()).expect("signed again");

            assert_eq!(fx.passkey_prompts.shown().len(), prompts, "{confirm}");
            assert_eq!(idle_left(&fx, at) > before, prompts > 0, "{confirm}");
        }
    }

    /// An approval is one for the passkey, however the page asked: one given to
    /// a button's request is the page that waits's, and the other way about.
    #[test]
    fn an_approval_under_once_is_kept_for_a_page_that_waits_and_for_a_button() {
        for waiting_first in [false, true] {
            let fx = fixture_overriding(
                &[("personal", "github.com", autofill(Confirm::Once))],
                vec![github("alice", "id")],
                vec![],
                vec![],
            );
            fx.passkey_prompts.push(picked(0));
            let (first, second) = if waiting_first {
                (waiting(), request())
            } else {
                (request(), waiting())
            };

            sign_in(&fx, &first).expect("approved");
            sign_in(&fx, &second).expect("signed with no prompt");

            assert_eq!(fx.passkey_prompts.shown().len(), 1, "{waiting_first}");
        }
    }

    /// Several accounts are a choice for a page that waits, whatever `confirm`
    /// says, and the one picked is kept under `"once"`.
    #[test]
    fn several_accounts_are_asked_of_a_page_that_waits_whatever_confirm_says() {
        for confirm in [Confirm::Always, Confirm::Once, Confirm::Never] {
            let fx = fixture_overriding(
                &[("personal", "github.com", autofill(confirm))],
                vec![github("alice", "id-a"), github("alice-ci", "id-b")],
                vec![],
                vec![],
            );
            fx.passkey_prompts.push(picked(1));

            let signed = sign_in(&fx, &waiting()).expect("signed");

            assert_eq!(*signed.credential_id, b"id-b", "{confirm}");
            let question = &fx.passkey_prompts.shown_questions()[0];
            let lines = fx.passkey_prompts.shown_lines().remove(0);
            assert_eq!(
                question.message,
                "Sign in to github.com with which account?"
            );
            assert_eq!(lines, ["alice [personal]", "alice-ci [personal]", "Deny"]);
        }
    }

    /// `with_work_locked_confirming`, with the settings of each `(database,
    /// site, settings)` as the override of that site in that database.
    fn with_work_locked_overriding(
        overrides: &[(&str, &str, PasskeySettings)],
        personal: Vec<TestEntry>,
        work: Vec<TestEntry>,
    ) -> Fixture {
        let fx = fixture_overriding(overrides, personal, vec![], vec![]);
        fx.lock_holding("work", work);
        fx
    }

    /// A locked database that sets `autofill` is unlocked for a page that
    /// waits, on the password prompt, and then approved as `confirm` says,
    /// with no line that hands the request back.
    #[test]
    fn a_locked_database_that_autofills_is_unlocked_for_a_page_that_waits() {
        for (confirm, approval) in [
            (Confirm::Always, true),
            (Confirm::Once, true),
            (Confirm::Never, false),
        ] {
            let fx = with_work_locked_overriding(
                &[("work", "github.com", autofill(confirm))],
                vec![],
                vec![github("bob", "work-id")],
            );
            fx.prompts.push(answer(PASSWORD));
            fx.passkey_prompts.push(picked(0));

            let signed = sign_in(&fx, &waiting()).expect("signed");

            assert_eq!(*signed.credential_id, b"work-id", "{confirm}");
            assert_eq!(
                fx.prompts.shown(),
                ["Unlock database work to sign in to github.com?"]
            );
            assert!(!is_locked(&fx, "work"));
            let shown = fx.passkey_prompts.shown_lines();
            assert_eq!(shown.len(), usize::from(approval), "{confirm}");
            for lines in shown {
                assert_eq!(lines, ["Allow", "Deny"], "{confirm}");
            }
        }
    }

    /// The lone password prompt of a page that waits, dismissed, is
    /// `another_authenticator` as a button's is, and every other end is a
    /// refusal. The client leaves the page to the browser for either.
    #[test]
    fn a_dismissed_lone_password_prompt_of_a_page_that_waits_is_another_authenticator() {
        for (step, expected) in [
            (
                Step::new(PromptOutcome::Cancelled),
                Error::AnotherAuthenticator,
            ),
            (Step::new(PromptOutcome::TimedOut), Error::Refused),
            (answer("not the password"), Error::Refused),
        ] {
            let fx = with_work_locked_overriding(
                &[("work", "github.com", autofill(Confirm::Always))],
                vec![],
                vec![github("bob", "work-id")],
            );
            fx.prompts.push(step);

            assert_eq!(sign_in(&fx, &waiting()).err(), Some(expected));

            assert!(fx.passkey_prompts.shown().is_empty());
            assert!(is_locked(&fx, "work"));
        }
    }

    /// An unlocked passkey and a locked database that both autofill the site
    /// are one choice, with an unlock line and a `Deny`: the unlock goes on
    /// with that database alone, in a prompt with no hand-back line either, and
    /// a dismissed unlock is a refusal, as it is for a button.
    #[test]
    fn a_choice_for_a_page_that_waits_has_an_unlock_line_and_ends_with_deny() {
        let both = [
            ("personal", "github.com", autofill(Confirm::Always)),
            ("work", "github.com", autofill(Confirm::Always)),
        ];
        let fx = with_work_locked_overriding(
            &both,
            vec![github("alice", "id")],
            vec![github("bob", "work-id")],
        );
        fx.passkey_prompts.push(picked(1));
        fx.passkey_prompts.push(picked(0));
        fx.prompts.push(answer(PASSWORD));

        let signed = sign_in(&fx, &waiting()).expect("signed");

        assert_eq!(*signed.credential_id, b"work-id");
        assert_eq!(
            fx.passkey_prompts.shown_lines()[0],
            ["alice [personal]", "Unlock work", "Deny"]
        );
        assert_eq!(fx.passkey_prompts.shown_lines()[1], ["Allow", "Deny"]);

        let fx = with_work_locked_overriding(
            &both,
            vec![github("alice", "id")],
            vec![github("bob", "work-id")],
        );
        fx.passkey_prompts.push(picked(1));
        fx.prompts.push(Step::new(PromptOutcome::Cancelled));

        assert_eq!(sign_in(&fx, &waiting()).err(), Some(Error::Refused));
        assert!(is_locked(&fx, "work"));
    }

    /// A locked database that doesn't set `autofill` is not on offer to a page
    /// that waits: the unlocked passkey that does is approved alone, and a
    /// `"never"` that would have asked, with the offer, signs.
    #[test]
    fn a_locked_database_without_autofill_is_not_offered_to_a_page_that_waits() {
        let fx = with_work_locked_overriding(
            &[
                ("personal", "github.com", autofill(Confirm::Never)),
                ("work", "github.com", PasskeySettings::default()),
            ],
            vec![github("alice", "id")],
            vec![github("bob", "work-id")],
        );

        let signed = sign_in(&fx, &waiting()).expect("signed with no prompt");

        assert_eq!(*signed.credential_id, b"id");
        assert!(fx.passkey_prompts.shown().is_empty());
        assert!(fx.prompts.shown().is_empty());
        assert!(is_locked(&fx, "work"));
    }

    /// An account of the site in an unlocked database that doesn't set `autofill`
    /// is no choice for a page that waits: a site whose `confirm` is `"never"`
    /// there is signed in with no prompt, where its button's request has two
    /// accounts to choose between and asks.
    #[test]
    fn an_unlocked_database_without_autofill_is_no_choice_for_a_page_that_waits() {
        let fx = fixture_overriding(
            &[("personal", "github.com", autofill(Confirm::Never))],
            vec![github("alice", "id")],
            vec![github("bob", "work-id")],
            vec![],
        );

        let signed = sign_in(&fx, &waiting()).expect("signed with no prompt");

        assert_eq!(*signed.credential_id, b"id");
        assert!(fx.passkey_prompts.shown().is_empty());

        fx.passkey_prompts.push(picked(1));
        let signed = sign_in(&fx, &request()).expect("signed");
        assert_eq!(*signed.credential_id, b"work-id");
        assert_eq!(
            fx.passkey_prompts.shown_lines()[0],
            [
                "alice [personal]",
                "bob [work]",
                "Use another authenticator",
                "Deny"
            ]
        );
    }

    /// A credential found in two databases is one candidate, from the first
    /// that is asked, which for a page that waits is the first whose override
    /// sets `autofill`: its `confirm` decides.
    #[test]
    fn a_credential_in_two_databases_comes_from_the_first_that_autofills_for_a_page_that_waits() {
        let fx = fixture_overriding(
            &[
                ("personal", "github.com", PasskeySettings::default()),
                ("work", "github.com", autofill(Confirm::Never)),
            ],
            vec![github("alice", "same")],
            vec![github("alice", "same")],
            vec![],
        );

        let signed = sign_in(&fx, &waiting()).expect("signed with no prompt");

        assert_eq!(*signed.credential_id, b"same");
        assert!(
            fx.passkey_prompts.shown().is_empty(),
            "work's `confirm` decides"
        );

        // A button's request has the first database's, which asks.
        fx.passkey_prompts.push(picked(0));
        sign_in(&fx, &request()).expect("signed");
        assert_eq!(fx.passkey_prompts.shown().len(), 1);
    }

    /// A requester that leaves while the approval of a page that waits is up
    /// ends it, and nothing is signed, as for a button's request.
    #[test]
    fn a_requester_that_leaves_while_the_approval_of_a_page_that_waits_is_up_ends_it() {
        let fx = fixture_overriding(
            &[("personal", "github.com", autofill(Confirm::Always))],
            vec![github("alice", "id")],
            vec![],
            vec![],
        );
        let requester = CancelSource::new();
        let left = requester.token();
        fx.passkey_prompts
            .push(picked(0).while_up(move || drop(requester)));

        let outcome = fx
            .api
            .passkey_sign_in(&waiting(), &requester_in(true), || left);

        assert_eq!(outcome.err(), Some(Error::Refused));
    }

    #[test]
    fn a_sign_in_nobody_was_asked_about_notifies_without_the_account() {
        let fx = confirming(Confirm::Never, vec![github("alice-the-account", "the-id")]);

        sign_in(&fx, &request()).expect("signed");

        let notified = fx.notified();
        assert_eq!(notified.len(), 1);
        assert_eq!(notified[0].headline, "Passkey used");
        assert_eq!(
            notified[0].detail,
            "Signed in to github.com with a passkey in \"personal\", not asked (confirm = \"never\")"
        );
        assert!(!format!("{notified:?}").contains("alice"));
    }

    #[test]
    fn a_sign_in_the_user_approved_on_screen_does_not_notify() {
        let fx = confirming(Confirm::Always, vec![github("alice", "id")]);
        fx.passkey_prompts.push(picked(0));

        sign_in(&fx, &request()).expect("signed");

        assert!(fx.notified().is_empty());
    }

    #[test]
    fn a_sign_in_that_is_refused_does_not_notify() {
        let fx = confirming(Confirm::Always, vec![github("alice", "id")]);
        fx.passkey_prompts
            .push(Step::new(PromptOutcome::Answer(99)));

        assert!(sign_in(&fx, &request()).is_err());

        assert!(fx.notified().is_empty());
    }
}
