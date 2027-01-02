//! What the passkey prompts ask and what each line of them means: a pure
//! decision from the site, the passkeys that can answer and the locked
//! databases that could (`docs/browser.md` § 7.5), and whether anything is
//! asked at all.
//!
//! The question and the meaning of each of its lines are made together, so the
//! two can't disagree: the answer is the index of a line, and [`Menu::pick`]
//! says what it chose. Every piece that comes from a database (the account's
//! name, the database's) is escaped and cut to a budget of its own. The site is
//! shown whole: the site check has proved it is the end of a page's host, which
//! is a name of at most 253 bytes made of letters, digits, `-`, `_` and `.`.

use serde_json::json;

use super::candidates::Candidate;
use crate::output::{escape_one_line, quoted};
use crate::prompt::{Choice, Confirmation, Decision, Question};

/// The most bytes (escaped, and quoted where the message quotes it, but not
/// counting the quote marks) an account's name takes of what the user reads,
/// and a database's. The confirmation's message is one line the prompt caps at 320
/// bytes: the worst, for a site of 253 bytes and an account that fills its
/// budget, is 319 (`the_worst_message_fits_the_prompt_cap`), so the site is
/// always whole. The unlock's is at most 309
/// (`the_unlock_message_fits_the_prompt_cap`). Both are numbers chosen, not
/// derived from a measurement.
const MAX_ACCOUNT_LEN: usize = 40;
const MAX_DATABASE_LEN: usize = 24;

const ANOTHER_AUTHENTICATOR: &str = "Use another authenticator";
const DENY: &str = "Deny";

/// What a line of the prompt means.
#[derive(Debug, Clone, Copy)]
pub(super) enum Pick<'a> {
    /// Sign in with this passkey.
    Account(&'a Candidate),
    /// Unlock this database, to sign in with a passkey it holds.
    Unlock(&'a str),
    /// Hand the request back to the browser.
    AnotherAuthenticator,
    /// Don't sign in.
    Deny,
}

/// What the user is asked: to approve one passkey, or to choose.
pub(super) enum Ask {
    Confirmation(Confirmation),
    Choice(Choice),
}

impl Ask {
    /// The question, whichever kind it is.
    #[cfg(test)]
    pub(super) fn question(&self) -> &Question {
        match self {
            Ask::Confirmation(confirmation) => &confirmation.question,
            Ask::Choice(choice) => &choice.question,
        }
    }

    /// The lines the user picks among, in order. A confirmation's are `Allow`,
    /// the line that hands the request back if it has one, and `Deny`.
    #[cfg(test)]
    pub(super) fn lines(&self) -> Vec<String> {
        match self {
            Ask::Confirmation(confirmation) => confirmation.lines(),
            Ask::Choice(choice) => choice.lines.clone(),
        }
    }
}

/// The question the user answers, and the meaning of each line of it.
pub(super) struct Menu<'a> {
    pub(super) ask: Ask,
    /// One for each of the lines of `ask`, in its order.
    picks: Vec<Pick<'a>>,
}

impl<'a> Menu<'a> {
    /// What the line `line` of the question means. A line the question doesn't
    /// have is a `Deny`: nothing is signed for an answer that isn't one of the
    /// lines.
    pub(super) fn pick(&self, line: usize) -> Pick<'a> {
        self.picks.get(line).copied().unwrap_or(Pick::Deny)
    }

    /// What a confirmation's answer means: the pick of the line that means it, in
    /// the confirmation's own table of lines. An answer the confirmation has no line
    /// for is a `Deny`.
    pub(super) fn pick_decision(&self, decision: Decision) -> Pick<'a> {
        match &self.ask {
            Ask::Confirmation(confirmation) => confirmation
                .line_of(decision)
                .map_or(Pick::Deny, |line| self.pick(line)),
            Ask::Choice(_) => Pick::Deny,
        }
    }
}

/// The question about signing in to `site` with one of `candidates`, which
/// are in the order their lines have, or by unlocking one of `unlocks`, the
/// locked databases on offer, which are in the order of theirs.
///
/// With one candidate and no database, it is a confirmation: `Approve sign-in to
/// github.com as "alice"?`, with the lines `Allow`, `Use another
/// authenticator` and `Deny`. Otherwise the user chooses: `Sign in to
/// github.com with which account?`, with a line for each account, `alice
/// [personal]`, then one for each database, `Unlock work`, then the last two.
/// For a page that `waiting` for a passkey `Use another authenticator` is
/// left out of both: the page is with the browser already, which a `Deny`
/// leaves it to.
/// The data a prompt program gets beside the message is `site`, `accounts`, the
/// name and database of each, in the order of the lines, and `unlock`, the
/// databases' names in the order of theirs, which is left out when there are
/// none. A confirmation is about the one database that holds the passkey, so it
/// has `database` too, as the config names it, the way every other prompt
/// about one database gives it; a choice has none, each account naming its own.
pub(super) fn menu<'a>(
    site: &str,
    candidates: &'a [Candidate],
    unlocks: &'a [String],
    waiting: bool,
) -> Menu<'a> {
    let endings: &[(&str, Pick<'a>)] = if waiting {
        &[(DENY, Pick::Deny)]
    } else {
        &[
            (ANOTHER_AUTHENTICATOR, Pick::AnotherAuthenticator),
            (DENY, Pick::Deny),
        ]
    };
    let accounts: Vec<_> = candidates
        .iter()
        .map(|candidate| {
            json!({
                "name": escape_one_line(&candidate.passkey.account, MAX_ACCOUNT_LEN),
                "database": escape_one_line(&candidate.db, MAX_DATABASE_LEN),
            })
        })
        .collect();
    let databases: Vec<String> = unlocks
        .iter()
        .map(|db| escape_one_line(db, MAX_DATABASE_LEN))
        .collect();
    let question = |message: String| {
        let question = Question::new(message)
            .with("site", site)
            .with("accounts", accounts.clone());
        if databases.is_empty() {
            question
        } else {
            question.with("unlock", databases.clone())
        }
    };
    match (candidates, unlocks) {
        ([only], []) => {
            let account = quoted(&only.passkey.account, MAX_ACCOUNT_LEN);
            let confirmation = Confirmation::new(
                question(format!("Approve sign-in to {site} as \"{account}\"?"))
                    .with("database", only.db.as_str()),
                // What a system dialog says it asks to allow, as its reason: `sign in to
                // github.com as "alice"`.
                format!("sign in to {site} as \"{account}\""),
            );
            Menu {
                ask: Ask::Confirmation(if waiting {
                    confirmation
                } else {
                    confirmation.with_another(ANOTHER_AUTHENTICATOR)
                }),
                picks: std::iter::once(Pick::Account(only))
                    .chain(endings.iter().map(|(_, pick)| *pick))
                    .collect(),
            }
        }
        _ => Menu {
            ask: Ask::Choice(Choice::new(
                question(format!("Sign in to {site} with which account?")),
                candidates
                    .iter()
                    .map(|candidate| {
                        format!(
                            "{} [{}]",
                            escape_one_line(&candidate.passkey.account, MAX_ACCOUNT_LEN),
                            escape_one_line(&candidate.db, MAX_DATABASE_LEN)
                        )
                    })
                    .chain(databases.iter().map(|db| format!("Unlock {db}")))
                    .chain(endings.iter().map(|(line, _)| line.to_string())),
            )),
            picks: candidates
                .iter()
                .map(Pick::Account)
                .chain(unlocks.iter().map(|db| Pick::Unlock(db)))
                .chain(endings.iter().map(|(_, pick)| *pick))
                .collect(),
        },
    }
}

/// The database whose unlock is the first question, with no account to choose
/// between and no other database to choose: `unlocks` is that one.
pub(super) fn lone_unlock<'a>(candidates: &[Candidate], unlocks: &'a [String]) -> Option<&'a str> {
    match (candidates, unlocks) {
        ([], [only]) => Some(only),
        _ => None,
    }
}

/// The passkey a sign-in goes on with when nobody is asked: the only thing on
/// offer, with its site's `confirm` not asking for it (`Candidate::asks`). With
/// a choice to make, several passkeys or a locked database beside one, the user
/// is asked whatever each `confirm` says: choosing is the question.
pub(super) fn without_asking<'a>(
    candidates: &'a [Candidate],
    unlocks: &[String],
) -> Option<&'a Candidate> {
    match (candidates, unlocks) {
        ([only], []) if !only.asks() => Some(only),
        _ => None,
    }
}

/// The question that asks for the password of the database `db`, to sign in to
/// `site`: `Unlock database work to sign in to github.com?`. The data a prompt
/// program gets beside the message is `database` and `site`, the database as
/// the config names it, as the popup's unlock gives it; the message shows it
/// escaped and cut.
pub(super) fn unlock_question(db: &str, site: &str) -> Question {
    let shown = escape_one_line(db, MAX_DATABASE_LEN);
    Question::new(format!("Unlock database {shown} to sign in to {site}?"))
        .with("database", db)
        .with("site", site)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::super::testing::candidate;
    use super::*;
    use crate::config::Confirm;
    use crate::prompt::MAX_PROMPT_MESSAGE_LEN;
    use kpa_core::cancel::CancelSource;

    fn account_of(pick: Pick<'_>) -> Option<&str> {
        match pick {
            Pick::Account(candidate) => Some(&candidate.passkey.account),
            _ => None,
        }
    }

    #[test]
    fn one_account_is_an_approval_with_three_lines() {
        let source = CancelSource::new();
        let candidates = [candidate("personal", "alice", &source.token())];

        let menu = menu("github.com", &candidates, &[], false);

        assert_eq!(
            menu.ask.question().message,
            r#"Approve sign-in to github.com as "alice"?"#
        );
        assert_eq!(
            menu.ask.lines(),
            ["Allow", "Use another authenticator", "Deny"]
        );
        assert_eq!(
            Value::Object(menu.ask.question().data.clone()),
            json!({
                "database": "personal",
                "site": "github.com",
                "accounts": [{"name": "alice", "database": "personal"}],
            })
        );
        assert_eq!(account_of(menu.pick(0)), Some("alice"));
        assert!(matches!(menu.pick(1), Pick::AnotherAuthenticator));
        assert!(matches!(menu.pick(2), Pick::Deny));
    }

    #[test]
    fn several_accounts_are_a_choice_with_a_line_each_and_the_last_two() {
        let source = CancelSource::new();
        let token = source.token();
        let candidates = [
            candidate("personal", "alice", &token),
            candidate("personal", "alice-ci", &token),
            candidate("work", "a.martin", &token),
        ];

        let menu = menu("github.com", &candidates, &[], false);

        assert_eq!(
            menu.ask.question().message,
            "Sign in to github.com with which account?"
        );
        assert_eq!(
            menu.ask.lines(),
            [
                "alice [personal]",
                "alice-ci [personal]",
                "a.martin [work]",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert_eq!(
            Value::Object(menu.ask.question().data.clone()),
            json!({
                "site": "github.com",
                "accounts": [
                    {"name": "alice", "database": "personal"},
                    {"name": "alice-ci", "database": "personal"},
                    {"name": "a.martin", "database": "work"},
                ],
            })
        );
        let picked: Vec<_> = (0..3).map(|line| account_of(menu.pick(line))).collect();
        assert_eq!(picked, [Some("alice"), Some("alice-ci"), Some("a.martin")]);
        assert!(matches!(menu.pick(3), Pick::AnotherAuthenticator));
        assert!(matches!(menu.pick(4), Pick::Deny));
        // Each account names its own database: the prompt has none of its own.
        assert!(!menu.ask.question().data.contains_key("database"));
    }

    /// A line the question doesn't have is not a way to a signature.
    #[test]
    fn a_line_out_of_range_is_a_deny() {
        let source = CancelSource::new();
        let candidates = [candidate("personal", "alice", &source.token())];
        let menu = menu("github.com", &candidates, &[], false);

        for line in [3, 4, 100, usize::MAX] {
            assert!(matches!(menu.pick(line), Pick::Deny), "{line}");
        }
    }

    /// A page that waits is with the browser already, so its prompts have no
    /// line to hand the request back: the confirmation has `Allow` and `Deny`, a
    /// choice ends with `Deny`, and a line past the end is a `Deny` too.
    #[test]
    fn a_page_that_waits_has_no_line_to_hand_the_request_back() {
        let source = CancelSource::new();
        let token = source.token();
        let one = [candidate("personal", "alice", &token)];

        let confirmation = menu("github.com", &one, &[], true);

        assert_eq!(
            confirmation.ask.question().message,
            r#"Approve sign-in to github.com as "alice"?"#
        );
        assert_eq!(confirmation.ask.lines(), ["Allow", "Deny"]);
        let Ask::Confirmation(asked) = &confirmation.ask else {
            panic!("one account is a confirmation");
        };
        assert_eq!(asked.reason, r#"sign in to github.com as "alice""#);
        assert_eq!(account_of(confirmation.pick(0)), Some("alice"));
        for line in [1, 2, 100, usize::MAX] {
            assert!(matches!(confirmation.pick(line), Pick::Deny), "{line}");
        }

        let two = [
            candidate("personal", "alice", &token),
            candidate("work", "a.martin", &token),
        ];
        let unlocks = names(&["archive"]);
        let choice = menu("github.com", &two, &unlocks, true);
        assert!(matches!(choice.ask, Ask::Choice(_)));
        assert_eq!(
            choice.ask.lines(),
            [
                "alice [personal]",
                "a.martin [work]",
                "Unlock archive",
                "Deny"
            ]
        );
        assert_eq!(account_of(choice.pick(1)), Some("a.martin"));
        assert_eq!(unlocked_database(choice.pick(2)), Some("archive"));
        for line in [3, 4, 100] {
            assert!(matches!(choice.pick(line), Pick::Deny), "{line}");
        }
    }

    /// Whether the page waits changes the last lines and nothing else: for
    /// every number of accounts and locked databases the message and the data
    /// are the same, no line of a waiting prompt hands the request back, and the
    /// lines it has mean what they mean in the other.
    #[test]
    fn waiting_takes_one_line_away_and_changes_nothing_else() {
        let source = CancelSource::new();
        let token = source.token();
        let accounts = [
            candidate("personal", "alice", &token),
            candidate("personal", "alice-ci", &token),
        ];
        let databases = names(&["work", "archive"]);

        for found in 0..=2 {
            for locked in 0..=2 {
                let (candidates, unlocks) = (&accounts[..found], &databases[..locked]);
                let asking = menu("github.com", candidates, unlocks, false);
                let waiting = menu("github.com", candidates, unlocks, true);
                let name = format!("{found} accounts, {locked} locked databases");

                assert_eq!(
                    asking.ask.question().message,
                    waiting.ask.question().message,
                    "{name}"
                );
                assert_eq!(
                    asking.ask.question().data,
                    waiting.ask.question().data,
                    "{name}"
                );
                let mut lines = asking.ask.lines().clone();
                lines.retain(|line| line != "Use another authenticator");
                assert_eq!(lines, waiting.ask.lines(), "{name}");
                for line in 0..=asking.ask.lines().len() {
                    assert!(
                        !matches!(waiting.pick(line), Pick::AnotherAuthenticator),
                        "{name}, line {line}"
                    );
                }
                let last = waiting.ask.lines().len() - 1;
                assert_eq!(waiting.ask.lines()[last], "Deny", "{name}");
                assert!(matches!(waiting.pick(last), Pick::Deny), "{name}");
                assert!(matches!(waiting.pick(last + 1), Pick::Deny), "{name}");
                for line in 0..last {
                    assert_eq!(
                        format!("{:?}", waiting.pick(line)),
                        format!("{:?}", asking.pick(line)),
                        "{name}, line {line}"
                    );
                }
            }
        }
    }

    /// The pick of a line is the passkey whose line it is, for every line.
    #[test]
    fn each_account_line_is_the_candidate_it_names() {
        let source = CancelSource::new();
        let token = source.token();
        let names: Vec<String> = (0..20).map(|n| format!("account-{n}")).collect();
        let candidates: Vec<_> = names
            .iter()
            .map(|name| candidate("personal", name, &token))
            .collect();

        let menu = menu("example.org", &candidates, &[], false);

        assert_eq!(menu.ask.lines().len(), 22);
        for (line, name) in names.iter().enumerate() {
            assert_eq!(account_of(menu.pick(line)), Some(name.as_str()));
            assert_eq!(menu.ask.lines()[line], format!("{name} [personal]"));
        }
    }

    /// An account or database that is database content can't carry on the
    /// sentence, hide the site or break the line: it is quoted, escaped and
    /// cut, in the message, the lines and the data.
    #[test]
    fn what_comes_from_the_database_is_escaped_quoted_and_cut() {
        let source = CancelSource::new();
        let token = source.token();
        let hostile = "al\"ice\u{202e}\nDeny? \\ and then some more characters to cut";
        let one = [candidate("per\tsonal\u{200b}", hostile, &token)];
        let two = [
            candidate("per\tsonal\u{200b}", hostile, &token),
            candidate("work", hostile, &token),
        ];

        let confirmation = menu("github.com", &one, &[], false);
        assert_eq!(
            confirmation.ask.question().message,
            "Approve sign-in to github.com as \"al\\\"ice\\u202e\\u000aDeny? \\\\ and then som\"?"
        );
        assert!(
            !confirmation
                .ask
                .question()
                .message
                .contains(['\n', '\t', '\u{202e}'])
        );
        let data = Value::Object(confirmation.ask.question().data.clone());
        assert_eq!(
            data["accounts"][0]["database"], "per\\u0009sonal\\u200b",
            "the data escapes"
        );
        // The database as the config names it: the prompt escapes every string
        // of its data when it asks, as it does for the password prompts' database.
        assert_eq!(data["database"], "per\tsonal\u{200b}");
        assert!(data["accounts"][0]["name"].as_str().unwrap().len() <= MAX_ACCOUNT_LEN);

        let choice = menu("github.com", &two, &[], false);
        for line in &choice.ask.lines()[..2] {
            assert!(!line.contains(['\n', '\t', '\u{202e}']), "{line}");
            assert!(
                line.len() <= MAX_ACCOUNT_LEN + MAX_DATABASE_LEN + 3,
                "{line}"
            );
        }
    }

    /// An account called `Deny` or `Allow` is not a line a user could take
    /// for one of the others: an account line always ends in its database.
    #[test]
    fn an_account_line_is_never_one_of_the_other_lines() {
        let source = CancelSource::new();
        let token = source.token();
        let candidates = [
            candidate("personal", "Deny", &token),
            candidate("personal", "Use another authenticator", &token),
            candidate("personal", "Allow", &token),
        ];

        let menu = menu("github.com", &candidates, &[], false);

        let lines = &menu.ask.lines();
        assert_eq!(lines[0], "Deny [personal]");
        assert_eq!(lines[1], "Use another authenticator [personal]");
        assert_eq!(lines[3], "Use another authenticator");
        assert_eq!(lines[4], "Deny");
    }

    /// A site of 253 bytes and an account that fills its budget make the
    /// longest message, and it is under the prompt's cap, so the site is
    /// never cut.
    #[test]
    fn the_worst_message_fits_the_prompt_cap() {
        let site = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(site.len(), 253);
        let source = CancelSource::new();
        // Every character of the account is a quote, which the message writes
        // as two, so the account takes its whole budget.
        let candidates = [candidate("personal", &"\"".repeat(60), &source.token())];

        let message = menu(&site, &candidates, &[], false)
            .ask
            .question()
            .message
            .clone();

        assert!(message.contains(&site));
        assert_eq!(message.len(), 319, "{message}");
        assert!(message.len() <= MAX_PROMPT_MESSAGE_LEN);
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    fn unlocked_database(pick: Pick<'_>) -> Option<&str> {
        match pick {
            Pick::Unlock(db) => Some(db),
            _ => None,
        }
    }

    /// An account and a locked database are a choice, even though there is one
    /// account: a line for the account, one for the unlock, then the last two,
    /// and the data says which databases are locked.
    #[test]
    fn an_account_and_a_locked_database_are_a_choice_with_an_unlock_line() {
        let source = CancelSource::new();
        let candidates = [candidate("personal", "alice", &source.token())];
        let unlocks = names(&["work"]);

        let menu = menu("github.com", &candidates, &unlocks, false);

        assert_eq!(
            menu.ask.question().message,
            "Sign in to github.com with which account?"
        );
        assert_eq!(
            menu.ask.lines(),
            [
                "alice [personal]",
                "Unlock work",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert_eq!(
            Value::Object(menu.ask.question().data.clone()),
            json!({
                "site": "github.com",
                "accounts": [{"name": "alice", "database": "personal"}],
                "unlock": ["work"],
            })
        );
        assert_eq!(account_of(menu.pick(0)), Some("alice"));
        assert_eq!(unlocked_database(menu.pick(1)), Some("work"));
        assert!(matches!(menu.pick(2), Pick::AnotherAuthenticator));
        assert!(matches!(menu.pick(3), Pick::Deny));
        assert!(matches!(menu.pick(4), Pick::Deny));
    }

    /// With no account, several databases are a choice of unlocks alone, in
    /// the order they are given, and the accounts in the data are none.
    #[test]
    fn several_locked_databases_are_a_choice_of_unlocks() {
        let unlocks = names(&["work", "archive"]);

        let menu = menu("github.com", &[], &unlocks, false);

        assert_eq!(
            menu.ask.question().message,
            "Sign in to github.com with which account?"
        );
        assert_eq!(
            menu.ask.lines(),
            [
                "Unlock work",
                "Unlock archive",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert_eq!(
            Value::Object(menu.ask.question().data.clone()),
            json!({"site": "github.com", "accounts": [], "unlock": ["work", "archive"]})
        );
        assert_eq!(unlocked_database(menu.pick(0)), Some("work"));
        assert_eq!(unlocked_database(menu.pick(1)), Some("archive"));
        assert!(matches!(menu.pick(2), Pick::AnotherAuthenticator));
        assert!(matches!(menu.pick(3), Pick::Deny));
    }

    /// With no database on offer the data has no `unlock`.
    #[test]
    fn the_data_has_no_unlock_without_a_locked_database() {
        let source = CancelSource::new();
        let candidates = [
            candidate("personal", "alice", &source.token()),
            candidate("work", "bob", &source.token()),
        ];

        let menu = menu("github.com", &candidates, &[], false);

        assert!(!menu.ask.question().data.contains_key("unlock"));
    }

    /// An unlock line is `Unlock` and the database's name, escaped and cut as
    /// every database name is, and no line is `Deny`.
    #[test]
    fn what_comes_from_the_config_in_an_unlock_line_is_escaped_and_cut() {
        let hostile = names(&["wo\nrk\u{202e}", &"d".repeat(60)]);

        let menu = menu("github.com", &[], &hostile, false);

        let lines = &menu.ask.lines();
        assert_eq!(lines[0], "Unlock wo\\u000ark\\u202e");
        assert_eq!(lines[1], format!("Unlock {}", "d".repeat(MAX_DATABASE_LEN)));
        assert!(lines.iter().all(|line| !line.contains(['\n', '\u{202e}'])));
        assert_eq!(
            menu.ask.question().data["unlock"],
            json!(["wo\\u000ark\\u202e", "d".repeat(MAX_DATABASE_LEN)])
        );
        // The data's own text is the one the lines say.
        assert!(matches!(menu.pick(0), Pick::Unlock("wo\nrk\u{202e}")));
    }

    /// An unlock line is never one of the last two, whatever the database is
    /// called, and an account called `Unlock work` is no unlock line.
    #[test]
    fn an_unlock_line_is_never_one_of_the_other_lines() {
        let source = CancelSource::new();
        let candidates = [candidate("personal", "Unlock work", &source.token())];
        let unlocks = names(&["Deny", "work"]);

        let menu = menu("github.com", &candidates, &unlocks, false);

        assert_eq!(
            menu.ask.lines(),
            [
                "Unlock work [personal]",
                "Unlock Deny",
                "Unlock work",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert_eq!(account_of(menu.pick(0)), Some("Unlock work"));
        assert_eq!(unlocked_database(menu.pick(2)), Some("work"));
    }

    /// The one database whose unlock is the first question is the only thing to
    /// ask: no account, and one database. Nothing else is.
    #[test]
    fn only_one_locked_database_and_no_account_is_a_lone_unlock() {
        let source = CancelSource::new();
        let candidates = [candidate("personal", "alice", &source.token())];

        assert_eq!(lone_unlock(&[], &names(&["work"])), Some("work"));
        assert_eq!(lone_unlock(&[], &names(&["work", "archive"])), None);
        assert_eq!(lone_unlock(&[], &[]), None);
        assert_eq!(lone_unlock(&candidates, &names(&["work"])), None);
        assert_eq!(lone_unlock(&candidates, &[]), None);
    }

    /// The unlock question names the database and the site, and says what the
    /// password is for.
    #[test]
    fn the_unlock_question_names_the_database_and_the_site() {
        let question = unlock_question("work", "github.com");

        assert_eq!(
            question.message,
            "Unlock database work to sign in to github.com?"
        );
        assert_eq!(
            Value::Object(question.data),
            json!({"database": "work", "site": "github.com"})
        );
    }

    /// A database name that is config content can't carry on the sentence, and
    /// is cut in the message. The data has it as the config names it, as the
    /// popup's unlock does, and the prompt escapes it as it escapes every
    /// string of the data.
    #[test]
    fn a_hostile_database_name_cannot_carry_on_the_unlock_question() {
        let question = unlock_question("wo\nrk\u{202e}Allow", "github.com");

        assert_eq!(
            question.message,
            "Unlock database wo\\u000ark\\u202eAllow to sign in to github.com?"
        );
        assert!(!question.message.contains(['\n', '\u{202e}']));
        assert_eq!(question.data["database"], "wo\nrk\u{202e}Allow");
        let long = unlock_question(&"d".repeat(60), "github.com");
        assert_eq!(
            long.message,
            format!(
                "Unlock database {} to sign in to github.com?",
                "d".repeat(MAX_DATABASE_LEN)
            )
        );
        assert_eq!(long.data["database"], "d".repeat(60));
    }

    /// A site of 253 bytes and a database that fills its budget make the longest
    /// unlock message, 309 bytes, under the prompt's cap: the site is never
    /// cut.
    #[test]
    fn the_unlock_message_fits_the_prompt_cap() {
        let site = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(site.len(), 253);

        let message = unlock_question(&"d".repeat(60), &site).message;

        assert!(message.contains(&site));
        assert_eq!(message.len(), 309, "{message}");
        assert!(message.len() <= MAX_PROMPT_MESSAGE_LEN);
    }

    /// The candidate `account` of `personal` whose site's `confirm` is
    /// `confirm`, and that is `approved_earlier`.
    fn confirming(
        account: &str,
        confirm: Confirm,
        approved_earlier: bool,
        unlock: &kpa_core::cancel::CancelToken,
    ) -> Candidate {
        Candidate {
            confirm,
            approved_earlier,
            ..candidate("personal", account, unlock)
        }
    }

    /// Nobody is asked only when one passkey is all there is, and its
    /// `confirm` doesn't ask: with no passkey, or a choice between several, or
    /// with a locked database beside one, whatever each `confirm` says, there is
    /// a question.
    #[test]
    fn nobody_is_asked_only_for_one_passkey_whose_confirm_does_not_ask() {
        let source = CancelSource::new();
        let token = source.token();
        let one_locked = ["work".to_string()];
        let two_locked = ["work".to_string(), "private".to_string()];
        for (confirm, approved_earlier, quiet) in [
            (Confirm::Always, false, false),
            (Confirm::Always, true, false),
            (Confirm::Once, false, false),
            (Confirm::Once, true, true),
            (Confirm::Never, false, true),
            (Confirm::Never, true, true),
        ] {
            let passkey = || confirming("alice", confirm, approved_earlier, &token);
            let name = format!("{confirm}, approved earlier: {approved_earlier}");

            // One passkey and nothing to unlock.
            assert_eq!(
                without_asking(&[passkey()], &[]).map(|c| c.passkey.account.as_str()),
                quiet.then_some("alice"),
                "{name}"
            );
            // A choice, whatever each one's `confirm`: several passkeys, a
            // locked database beside one, and nothing to sign with.
            assert!(
                without_asking(&[passkey(), passkey()], &[]).is_none(),
                "{name}"
            );
            assert!(
                without_asking(&[passkey()], &one_locked).is_none(),
                "{name}"
            );
            assert!(
                without_asking(&[passkey()], &two_locked).is_none(),
                "{name}"
            );
            assert!(
                without_asking(&[passkey(), passkey()], &one_locked).is_none(),
                "{name}"
            );
        }
        assert!(without_asking(&[], &[]).is_none());
        assert!(without_asking(&[], &one_locked).is_none());
        assert!(without_asking(&[], &two_locked).is_none());
    }
}
