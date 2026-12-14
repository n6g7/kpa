//! What a prompt asks: [`Question`], its one-line message and the data behind
//! it. A prompt program gets the message in `KPA_PROMPT_MESSAGE` and the data
//! as JSON in `KPA_PROMPT_DATA` (`docs/design.md`, "Configuration and
//! logging").
//!
//! The data holds the pieces the message is made of, so a program that wants
//! a richer display than one line doesn't parse the line. Whoever asks builds
//! both from the same pieces, so the two can't disagree. A prompt knows how it
//! asks, and nothing about what: the data's fields are the asker's.

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::message::{MAX_PROMPT_MESSAGE_LEN, sanitize_message};
use crate::output::escape_one_line;

/// A prompt's message, shown to the user in one line, and the data behind
/// it. A backend that doesn't draw the message itself shows the action
/// instead.
#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    /// Plain text. [`Prompt::ask`](super::Prompt::ask) sanitizes it before
    /// anything shows it.
    pub message: String,
    /// What the user is asked to allow, in the form a system dialog says it
    /// (`kpa is trying to use key "github" to log in to git@github.com`), for
    /// a backend that shows the system's own and not a program's. `None` for
    /// a question that has no such form; the program backends ignore it.
    /// [`Prompt::ask`](super::Prompt::ask) sanitizes it as it does the
    /// message.
    pub action: Option<String>,
    /// The lines a prompt that picks among several is offered, in order. Empty
    /// for a prompt that asks for text. [`Prompt::ask`](super::Prompt::ask)
    /// sanitizes each as it does the message and makes them distinct, and the
    /// answer of a prompt that picks is the index of the line chosen. Every
    /// line is written to the program before it answers, so the asker keeps
    /// their number small.
    pub choices: Vec<String>,
    /// Named values, JSON ones. [`Prompt::ask`](super::Prompt::ask) escapes
    /// every string in them, nested ones too; the asker cuts each to its
    /// budget. A prompt program's backend adds `v` to what is here.
    pub data: Map<String, Value>,
}

impl Question {
    /// A question that says `message` and has no data yet.
    pub fn new(message: impl Into<String>) -> Question {
        Question {
            message: message.into(),
            action: None,
            choices: Vec::new(),
            data: Map::new(),
        }
    }

    /// This question with `value` as its data's `field`.
    pub fn with(mut self, field: &str, value: impl Into<Value>) -> Question {
        self.data.insert(field.to_string(), value.into());
        self
    }

    /// This question with `action` as what a system dialog says it is asking
    /// to allow.
    pub fn with_action(mut self, action: impl Into<String>) -> Question {
        self.action = Some(action.into());
        self
    }

    /// This question offering `lines`, in this order, to pick among.
    pub fn with_choices(mut self, lines: impl IntoIterator<Item = impl Into<String>>) -> Question {
        self.choices = lines.into_iter().map(Into::into).collect();
        self
    }

    /// This question, made safe to display: its message is sanitized, every
    /// string in its data escaped the same way, and its lines sanitized and
    /// made distinct.
    pub(super) fn sanitized(&self) -> Question {
        Question {
            message: sanitize_message(&self.message),
            action: self.action.as_deref().map(sanitize_message),
            choices: distinct_lines(&self.choices),
            data: self
                .data
                .iter()
                .map(|(field, value)| (field.clone(), escaped(value)))
                .collect(),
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

    #[test]
    fn a_question_carries_its_fields() {
        let question = Question::new("Pick one")
            .with("count", 2)
            .with("choices", json!(["a", "b"]))
            .with("title", "Work")
            .with_choices(["a", "b"]);

        assert_eq!(question.message, "Pick one");
        assert_eq!(question.choices, ["a", "b"]);
        assert_eq!(
            Value::Object(question.data),
            json!({"count": 2, "choices": ["a", "b"], "title": "Work"})
        );
        assert!(Question::new("Unlock personal").choices.is_empty());
    }

    /// The action is sanitized as the message is, and a question has none
    /// unless it is given one.
    #[test]
    fn an_action_is_sanitized_like_the_message() {
        assert_eq!(Question::new("Unlock personal").action, None);
        assert_eq!(Question::new("Unlock personal").sanitized().action, None);

        let question = Question::new("Allow?").with_action("use key \u{202e}evil\nnow");

        assert_eq!(
            question.sanitized().action.as_deref(),
            Some("use key \\u202eevil\\u000anow")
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
        let question =
            Question::new("Pick").with_choices(["al\u{202e}ice\n[p]", "Deny", long.as_str()]);

        let safe = question.sanitized();

        assert_eq!(safe.choices[0], "al\\u202eice\\u000a[p]");
        assert_eq!(safe.choices[1], "Deny");
        assert_eq!(safe.choices[2], "a".repeat(MAX_PROMPT_MESSAGE_LEN));
    }

    /// Lines that are equal are numbered from the second on, so each line
    /// that is shown is one answer.
    #[test]
    fn lines_that_are_equal_are_numbered() {
        let question = Question::new("Pick").with_choices([
            "alice [personal]",
            "bob [personal]",
            "alice [personal]",
            "alice [personal]",
            "Deny",
        ]);

        assert_eq!(
            question.sanitized().choices,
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
        let question = Question::new("Pick").with_choices([
            "a",
            "a (2)",
            "a",
            "a (2)",
            "a (2) (2)",
            "x\u{200b}",
            "x\\u200b",
        ]);

        let lines = question.sanitized().choices;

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
        let question = Question::new("Pick").with_choices([&first, &second, &third, &third]);

        let lines = question.sanitized().choices;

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
