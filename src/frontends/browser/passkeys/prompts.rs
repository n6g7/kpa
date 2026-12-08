//! What the approval prompt asks and what each of its lines means: a pure
//! decision from the site and the passkeys that can answer (`docs/browser.md`
//! § 7.5).
//!
//! The question and the meaning of each of its lines are made together, so the
//! two can't disagree: the answer is the index of a line, and [`Menu::pick`]
//! says what it chose. Every piece that comes from a vault (the account's
//! name, the database's) is escaped and cut to a budget of its own. The site is
//! shown whole: the site check has proved it is the end of a page's host, which
//! is a name of at most 253 bytes made of letters, digits, `-`, `_` and `.`.

use serde_json::json;

use super::candidates::Candidate;
use crate::output::{escape_one_line, quoted};
use crate::prompt::Question;

/// The most bytes (escaped, and quoted where the message quotes it, but not
/// counting the quote marks) an account's name takes of what the user reads,
/// and a database's. The message is one line the prompt caps at 320 bytes: the
/// worst, for a site of 253 bytes and an account that fills its budget, is 319
/// (`the_worst_message_fits_the_prompt_cap`), so the site is always whole.
/// Both are numbers chosen, not derived from a measurement.
const MAX_ACCOUNT_LEN: usize = 40;
const MAX_DATABASE_LEN: usize = 24;

const ALLOW: &str = "Allow";
const ANOTHER_AUTHENTICATOR: &str = "Use another authenticator";
const DENY: &str = "Deny";

/// What a line of the prompt means.
#[derive(Debug, Clone, Copy)]
pub(super) enum Pick<'a> {
    /// Sign in with this passkey.
    Account(&'a Candidate),
    /// Hand the request back to the browser.
    AnotherAuthenticator,
    /// Don't sign in.
    Deny,
}

/// The question the user answers, and the meaning of each line of it.
pub(super) struct Menu<'a> {
    pub(super) question: Question,
    /// One for each line of `question`, in its order.
    picks: Vec<Pick<'a>>,
}

impl<'a> Menu<'a> {
    /// What the line `line` of the question means. A line the question doesn't
    /// have is a `Deny`: nothing is signed for an answer that isn't one of the
    /// lines.
    pub(super) fn pick(&self, line: usize) -> Pick<'a> {
        self.picks.get(line).copied().unwrap_or(Pick::Deny)
    }
}

/// The question about signing in to `site` with one of `candidates`, which
/// are in the order their lines have.
///
/// With one, it is an approval: `Approve sign-in to github.com as "alice"?`,
/// with the lines `Allow`, `Use another authenticator` and `Deny`. With
/// several, the user chooses: `Sign in to github.com with which account?`,
/// with a line for each account, `alice [personal]`, then the last two. The
/// data a prompt program gets beside the message is `site` and `accounts`, the
/// name and database of each, in the order of the lines. An approval is about
/// the one database that holds the passkey, so it has `database` too, as the
/// config names it, the way every other prompt about one database gives it; a
/// choice has none, each account naming its own.
pub(super) fn menu<'a>(site: &str, candidates: &'a [Candidate]) -> Menu<'a> {
    let accounts: Vec<_> = candidates
        .iter()
        .map(|candidate| {
            json!({
                "name": escape_one_line(&candidate.passkey.account, MAX_ACCOUNT_LEN),
                "database": escape_one_line(&candidate.db, MAX_DATABASE_LEN),
            })
        })
        .collect();
    let question = |message: String| {
        Question::new(message)
            .with("site", site)
            .with("accounts", accounts.clone())
    };
    match candidates {
        [only] => Menu {
            question: question(format!(
                "Approve sign-in to {site} as \"{}\"?",
                quoted(&only.passkey.account, MAX_ACCOUNT_LEN)
            ))
            .with("database", only.db.as_str())
            .with_choices([ALLOW, ANOTHER_AUTHENTICATOR, DENY]),
            picks: vec![Pick::Account(only), Pick::AnotherAuthenticator, Pick::Deny],
        },
        several => Menu {
            question: question(format!("Sign in to {site} with which account?")).with_choices(
                several
                    .iter()
                    .map(|candidate| {
                        format!(
                            "{} [{}]",
                            escape_one_line(&candidate.passkey.account, MAX_ACCOUNT_LEN),
                            escape_one_line(&candidate.db, MAX_DATABASE_LEN)
                        )
                    })
                    .chain([ANOTHER_AUTHENTICATOR.to_string(), DENY.to_string()]),
            ),
            picks: several
                .iter()
                .map(Pick::Account)
                .chain([Pick::AnotherAuthenticator, Pick::Deny])
                .collect(),
        },
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::super::testing::candidate;
    use super::*;
    use crate::cancel::CancelSource;
    use crate::prompt::MAX_PROMPT_MESSAGE_LEN;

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

        let menu = menu("github.com", &candidates);

        assert_eq!(
            menu.question.message,
            r#"Approve sign-in to github.com as "alice"?"#
        );
        assert_eq!(
            menu.question.choices,
            ["Allow", "Use another authenticator", "Deny"]
        );
        assert_eq!(
            Value::Object(menu.question.data.clone()),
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

        let menu = menu("github.com", &candidates);

        assert_eq!(
            menu.question.message,
            "Sign in to github.com with which account?"
        );
        assert_eq!(
            menu.question.choices,
            [
                "alice [personal]",
                "alice-ci [personal]",
                "a.martin [work]",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert_eq!(
            Value::Object(menu.question.data.clone()),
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
        assert!(!menu.question.data.contains_key("database"));
    }

    /// A line the question doesn't have is not a way to a signature.
    #[test]
    fn a_line_out_of_range_is_a_deny() {
        let source = CancelSource::new();
        let candidates = [candidate("personal", "alice", &source.token())];
        let menu = menu("github.com", &candidates);

        for line in [3, 4, 100, usize::MAX] {
            assert!(matches!(menu.pick(line), Pick::Deny), "{line}");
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

        let menu = menu("example.org", &candidates);

        assert_eq!(menu.question.choices.len(), 22);
        for (line, name) in names.iter().enumerate() {
            assert_eq!(account_of(menu.pick(line)), Some(name.as_str()));
            assert_eq!(menu.question.choices[line], format!("{name} [personal]"));
        }
    }

    /// An account or database that is vault content can't carry on the
    /// sentence, hide the site or break the line: it is quoted, escaped and
    /// cut, in the message, the lines and the data.
    #[test]
    fn what_comes_from_the_vault_is_escaped_quoted_and_cut() {
        let source = CancelSource::new();
        let token = source.token();
        let hostile = "al\"ice\u{202e}\nDeny? \\ and then some more characters to cut";
        let one = [candidate("per\tsonal\u{200b}", hostile, &token)];
        let two = [
            candidate("per\tsonal\u{200b}", hostile, &token),
            candidate("work", hostile, &token),
        ];

        let approval = menu("github.com", &one);
        assert_eq!(
            approval.question.message,
            "Approve sign-in to github.com as \"al\\\"ice\\u202e\\u000aDeny? \\\\ and then som\"?"
        );
        assert!(!approval.question.message.contains(['\n', '\t', '\u{202e}']));
        let data = Value::Object(approval.question.data.clone());
        assert_eq!(
            data["accounts"][0]["database"], "per\\u0009sonal\\u200b",
            "the data escapes"
        );
        // The database as the config names it: the prompt escapes every string
        // of its data when it asks, as it does for the unlock prompts' database.
        assert_eq!(data["database"], "per\tsonal\u{200b}");
        assert!(data["accounts"][0]["name"].as_str().unwrap().len() <= MAX_ACCOUNT_LEN);

        let choice = menu("github.com", &two);
        for line in &choice.question.choices[..2] {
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

        let menu = menu("github.com", &candidates);

        let lines = &menu.question.choices;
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

        let message = menu(&site, &candidates).question.message;

        assert!(message.contains(&site));
        assert_eq!(message.len(), 319, "{message}");
        assert!(message.len() <= MAX_PROMPT_MESSAGE_LEN);
    }
}
