//! What a prompt asks: [`Question`], its one-line message and the data behind
//! it, and the two kinds of question that add to it: a [`Confirmation`], which
//! the user allows or denies, and a [`Choice`], which picks one of several
//! lines. A prompt program gets the message in `KPA_PROMPT_MESSAGE` and the
//! data as JSON in `KPA_PROMPT_DATA` (`docs/design.md`, "Configuration and
//! logging").
//!
//! The data holds the pieces the message is made of, so a program that wants
//! a richer display than one line doesn't parse the line. Whoever asks builds
//! both from the same pieces, so the two can't disagree. A prompt knows how it
//! asks, and nothing about what: the data's fields are the asker's.

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::Decision;
use super::message::{MAX_PROMPT_MESSAGE_LEN, sanitize_message};
use crate::output::escape_one_line;

/// The first line of a confirmation, as a prompt program is offered it.
pub(super) const ALLOW: &str = "Allow";
/// The last line of a confirmation.
pub(super) const DENY: &str = "Deny";

/// A prompt's message, shown to the user in one line, and the data behind
/// it.
#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    /// Plain text. The askers sanitize it before anything shows it.
    pub message: String,
    /// Named values, JSON ones. The askers escape every string
    /// in them, nested ones too; the asker cuts each to its budget. A prompt
    /// program's backend adds `v` to what is here.
    pub data: Map<String, Value>,
}

impl Question {
    /// A question that says `message` and has no data yet.
    pub fn new(message: impl Into<String>) -> Question {
        Question {
            message: message.into(),
            data: Map::new(),
        }
    }

    /// This question with `value` as its data's `field`.
    pub fn with(mut self, field: &str, value: impl Into<Value>) -> Question {
        self.data.insert(field.to_string(), value.into());
        self
    }

    /// This question, made safe to display: its message is sanitized and
    /// every string in its data escaped the same way.
    pub(super) fn sanitized(&self) -> Question {
        Question {
            message: sanitize_message(&self.message),
            data: self
                .data
                .iter()
                .map(|(field, value)| (field.clone(), escaped(value)))
                .collect(),
        }
    }
}

/// A question the user allows or denies: an SSH signature, a passkey sign-in
/// with one account.
#[derive(Debug, Clone, PartialEq)]
pub struct Confirmation {
    pub question: Question,
    /// What the user is asked to allow, as the words a system dialog puts after
    /// the program's name: `use key "github" to log in to git@github.com`.
    /// It is a second text beside the question's message, made from the same
    /// pieces, because the message is what a prompt program shows
    /// (`KPA_PROMPT_MESSAGE`, a contract of its own) and a system dialog's
    /// sentence is built around this phrase. The askers sanitize it as they do
    /// the message.
    pub reason: String,
    /// The title of a second way out besides `Allow` and `Deny`, as `Use
    /// another authenticator`, which answers [`Decision::Another`]. `None`
    /// offers no such way.
    pub another: Option<String>,
}

impl Confirmation {
    /// A confirmation of `reason`, asked as `question`, with no second way out.
    pub fn new(question: Question, reason: impl Into<String>) -> Confirmation {
        Confirmation {
            question,
            reason: reason.into(),
            another: None,
        }
    }

    /// This confirmation offering `title` as a second way out.
    pub fn with_another(mut self, title: impl Into<String>) -> Confirmation {
        self.another = Some(title.into());
        self
    }

    /// The ways out, in the order they are offered, each as the line a prompt
    /// program shows and what it means: `Allow`, the second way out if there
    /// is one, and `Deny`. The lines and their meanings come from this one
    /// table, so what is shown and how an answer is read can't drift apart.
    pub fn options(&self) -> Vec<(String, Decision)> {
        std::iter::once((ALLOW.to_string(), Decision::Allow))
            .chain(self.another.clone().map(|title| (title, Decision::Another)))
            .chain(std::iter::once((DENY.to_string(), Decision::Deny)))
            .collect()
    }

    /// The lines a prompt program is offered, in order.
    pub fn lines(&self) -> Vec<String> {
        self.options().into_iter().map(|(line, _)| line).collect()
    }

    /// What picking line `line` of [`lines`](Self::lines) means, or `None` for
    /// a line that is not one of them.
    pub fn decision_of(&self, line: usize) -> Option<Decision> {
        self.options().get(line).map(|(_, decision)| *decision)
    }

    /// The line of [`lines`](Self::lines) that means `decision`, if there is
    /// one.
    pub fn line_of(&self, decision: Decision) -> Option<usize> {
        self.options()
            .iter()
            .position(|(_, meant)| *meant == decision)
    }

    /// This confirmation, made safe to display.
    pub(super) fn sanitized(&self) -> Confirmation {
        Confirmation {
            question: self.question.sanitized(),
            reason: sanitize_message(&self.reason),
            another: self.another.as_deref().map(sanitize_message),
        }
    }
}

/// A question that picks one of several lines: the passkey sign-in's menu of
/// accounts and locked databases. Its answer is the index of the line chosen.
#[derive(Debug, Clone, PartialEq)]
pub struct Choice {
    pub question: Question,
    /// The lines offered, in order. The askers sanitize each as
    /// it does the message and makes them distinct. Every line is written to
    /// the program before it answers, so the asker keeps their number small.
    pub lines: Vec<String>,
}

impl Choice {
    /// `question` offering `lines`, in this order, to pick among.
    pub fn new(question: Question, lines: impl IntoIterator<Item = impl Into<String>>) -> Choice {
        Choice {
            question,
            lines: lines.into_iter().map(Into::into).collect(),
        }
    }

    /// This choice, made safe to display: its question sanitized and its
    /// lines sanitized and made distinct.
    pub(super) fn sanitized(&self) -> Choice {
        Choice {
            question: self.question.sanitized(),
            lines: distinct_lines(&self.lines),
        }
    }
}

/// `choices`, each sanitized as a message is, and none equal to another: the
/// answer is matched against the lines as they are shown, so two that read
/// alike (equal to begin with, or cut to the same text) would leave the
/// first of them to answer for both. A line equal to an earlier one ends in
/// ` (2)`, ` (3)` and so on, cut to leave room for it.
fn distinct_lines(choices: &[String]) -> Vec<String> {
    let mut taken = HashSet::with_capacity(choices.len());
    let mut lines = Vec::with_capacity(choices.len());
    for choice in choices {
        let mut line = sanitize_message(choice);
        let mut number = 1;
        while taken.contains(&line) {
            number += 1;
            let suffix = format!(" ({number})");
            let room = MAX_PROMPT_MESSAGE_LEN - suffix.len();
            line = escape_one_line(choice, room) + &suffix;
        }
        taken.insert(line.clone());
        lines.push(line);
    }
    lines
}

/// `value` with every string in it, however deep, sanitized as a message is.
fn escaped(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(sanitize_message(text)),
        Value::Array(items) => Value::Array(items.iter().map(escaped).collect()),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(field, value)| (field.clone(), escaped(value)))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A choice offering `lines`.
    fn lines<S: Into<String>>(lines: impl IntoIterator<Item = S>) -> Choice {
        Choice::new(Question::new("Pick"), lines)
    }

    #[test]
    fn a_question_carries_its_fields() {
        let question = Question::new("Pick one")
            .with("count", 2)
            .with("choices", json!(["a", "b"]))
            .with("title", "Work");

        assert_eq!(question.message, "Pick one");
        assert_eq!(
            Value::Object(question.data),
            json!({"count": 2, "choices": ["a", "b"], "title": "Work"})
        );
    }

    /// The reason and the second way out are sanitized as the message is.
    #[test]
    fn a_confirmation_is_sanitized_like_the_message() {
        let confirmation = Confirmation::new(Question::new("Allow?"), "use key \u{202e}evil\nnow")
            .with_another("Use\u{202e} another");

        let safe = confirmation.sanitized();

        assert_eq!(safe.reason, "use key \\u202eevil\\u000anow");
        assert_eq!(safe.another.as_deref(), Some("Use\\u202e another"));
        assert_eq!(
            Confirmation::new(Question::new("x"), "y")
                .sanitized()
                .another,
            None
        );
    }

    /// A confirmation's lines are `Allow`, its second way out if it has one, and
    /// `Deny`.
    #[test]
    fn a_confirmation_lines_are_allow_the_second_way_out_and_deny() {
        let confirmation = Confirmation::new(Question::new("Allow?"), "do it");

        assert_eq!(confirmation.lines(), ["Allow", "Deny"]);
        assert_eq!(confirmation.decision_of(0), Some(Decision::Allow));
        assert_eq!(confirmation.decision_of(1), Some(Decision::Deny));
        assert_eq!(confirmation.decision_of(2), None);
        assert_eq!(confirmation.line_of(Decision::Another), None);
        assert_eq!(
            confirmation
                .with_another("Use another authenticator")
                .lines(),
            ["Allow", "Use another authenticator", "Deny"]
        );
    }

    /// Every string, at any depth, is escaped the way the message is, and what
    /// is not a string is left alone.
    #[test]
    fn sanitizing_escapes_every_string_however_deep() {
        let question = Question::new("Unlock\u{202e}evil")
            .with("name", "per\nsonal")
            .with(
                "nested",
                json!({"deep": ["a\u{200b}b", {"leaf": "x\ty"}], "n": 1}),
            );

        let safe = question.sanitized();

        assert_eq!(safe.message, "Unlock\\u202eevil");
        assert_eq!(
            Value::Object(safe.data),
            json!({
                "name": "per\\u000asonal",
                "nested": {"deep": ["a\\u200bb", {"leaf": "x\\u0009y"}], "n": 1},
            })
        );
    }

    /// A line is escaped and capped as the message is, in its order.
    #[test]
    fn sanitizing_escapes_and_caps_every_line() {
        let long = "a".repeat(MAX_PROMPT_MESSAGE_LEN + 10);
        let choice = lines(["al\u{202e}ice\n[p]", "Deny", long.as_str()]);

        let safe = choice.sanitized();

        assert_eq!(safe.lines[0], "al\\u202eice\\u000a[p]");
        assert_eq!(safe.lines[1], "Deny");
        assert_eq!(safe.lines[2], "a".repeat(MAX_PROMPT_MESSAGE_LEN));
    }

    /// Lines that are equal are numbered from the second on, so each line
    /// that is shown is one answer.
    #[test]
    fn lines_that_are_equal_are_numbered() {
        let question = lines([
            "alice [personal]",
            "bob [personal]",
            "alice [personal]",
            "alice [personal]",
            "Deny",
        ]);

        assert_eq!(
            question.sanitized().lines,
            [
                "alice [personal]",
                "bob [personal]",
                "alice [personal] (2)",
                "alice [personal] (3)",
                "Deny",
            ]
        );
    }

    /// A line that reads like an earlier one only after escaping, or that is
    /// numbered like one, is still told apart: no two lines of the result are
    /// equal.
    #[test]
    fn numbering_never_makes_two_lines_alike() {
        let question = lines([
            "a",
            "a (2)",
            "a",
            "a (2)",
            "a (2) (2)",
            "x\u{200b}",
            "x\\u200b",
        ]);

        let lines = question.sanitized().lines;

        assert_eq!(lines.len(), 7);
        let distinct: HashSet<_> = lines.iter().collect();
        assert_eq!(distinct.len(), 7, "{lines:?}");
    }

    /// Two lines that differ only past the cap are cut to the same text, and
    /// the second is cut further to make room for its number, on a character
    /// boundary and never inside an escape.
    #[test]
    fn lines_cut_to_the_same_text_are_told_apart_within_the_cap() {
        let prefix = "a".repeat(MAX_PROMPT_MESSAGE_LEN - 2);
        let first = format!("{prefix}\u{202e}1");
        let second = format!("{prefix}\u{202e}2");
        let third = format!("{}\u{e9}\u{e9}", "b".repeat(MAX_PROMPT_MESSAGE_LEN - 1));
        let question = lines([&first, &second, &third, &third]);

        let lines = question.sanitized().lines;

        assert_eq!(lines[0], prefix, "the escape didn't fit");
        assert_eq!(
            lines[1],
            format!("{} (2)", "a".repeat(MAX_PROMPT_MESSAGE_LEN - 4))
        );
        assert_eq!(lines[2], "b".repeat(MAX_PROMPT_MESSAGE_LEN - 1));
        assert_eq!(
            lines[3],
            format!("{} (2)", "b".repeat(MAX_PROMPT_MESSAGE_LEN - 4))
        );
        for line in &lines {
            assert!(line.len() <= MAX_PROMPT_MESSAGE_LEN, "{} bytes", line.len());
        }
    }
}
