//! What `kpa lock` and `kpa unlock` print: the line that says what they
//! locked or unlocked, with the mark `kpa status` gives that state. And the
//! sentence the reports of a scan (`kpa ssh keys`, `kpa passkeys`) end with
//! when it skipped databases because they were locked.
//!
//! Pure: the answer and the colouring in, text out. The database name goes
//! through `output::Paint`, which escapes it (`docs/threat-model.md` T-13).

use crate::output::{MAX_CELL_LEN, Paint, escape_one_line};
use serde::Deserialize;

/// What `lock` answers: the database it locked, or none when it locked
/// every one.
#[derive(Deserialize)]
pub struct Locked {
    db: Option<String>,
}

/// What `unlock` answers: the database it unlocked.
#[derive(Deserialize)]
pub struct Unlocked {
    db: String,
}

pub fn locked(answer: &Locked, paint: Paint) -> String {
    let what = match &answer.db {
        Some(db) => paint.bold(db),
        None => "every database".to_string(),
    };
    format!("{} {what}\n", paint.yellow("○ Locked"))
}

pub fn unlocked(answer: &Unlocked, paint: Paint) -> String {
    format!("{} {}\n", paint.green("● Unlocked"), paint.bold(&answer.db))
}

/// The sentence that names the databases a scan could not read because they
/// are locked, and what to do about it. The names are escaped.
pub fn not_scanned(locked: &[String]) -> String {
    not_scanned_with(locked, |_| None)
}

/// The same sentence, saying more of a database where `note` has something to
/// say of it: the words follow its escaped name in parentheses, and are kpa's
/// own, never a database's.
pub fn not_scanned_with(locked: &[String], note: impl Fn(&str) -> Option<String>) -> String {
    let names: Vec<String> = locked
        .iter()
        .map(|db| {
            let name = escape_one_line(db, MAX_CELL_LEN);
            match note(db) {
                Some(note) => format!("{name} ({note})"),
                None => name,
            }
        })
        .collect();
    format!(
        "Locked, not scanned: {} (`kpa unlock <database>` first)\n",
        names.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer<T: serde::de::DeserializeOwned>(line: &str) -> T {
        serde_json::from_str(line).expect("an answer")
    }

    #[test]
    fn one_database_is_named() {
        assert_eq!(
            locked(
                &answer(r#"{"v":3,"ok":true,"db":"personal"}"#),
                Paint::plain()
            ),
            "○ Locked personal\n"
        );
        assert_eq!(
            unlocked(
                &answer(r#"{"v":3,"ok":true,"db":"personal"}"#),
                Paint::plain()
            ),
            "● Unlocked personal\n"
        );
    }

    #[test]
    fn locking_all_says_so() {
        assert_eq!(
            locked(&answer(r#"{"v":3,"ok":true}"#), Paint::plain()),
            "○ Locked every database\n"
        );
    }

    #[test]
    fn colour_marks_the_state_and_the_name() {
        let line = r#"{"v":3,"ok":true,"db":"a"}"#;

        assert_eq!(
            locked(&answer(line), Paint::colour()),
            "\x1b[33m○ Locked\x1b[0m \x1b[1ma\x1b[0m\n"
        );
        assert_eq!(
            unlocked(&answer(line), Paint::colour()),
            "\x1b[32m● Unlocked\x1b[0m \x1b[1ma\x1b[0m\n"
        );
    }

    #[test]
    fn the_databases_a_scan_skipped_are_named_with_what_to_do() {
        assert_eq!(
            not_scanned(&["work".to_string(), "archive".to_string()]),
            "Locked, not scanned: work, archive (`kpa unlock <database>` first)\n"
        );
        assert_eq!(
            not_scanned(&["x\ny".to_string()]),
            "Locked, not scanned: x\\u000ay (`kpa unlock <database>` first)\n"
        );
    }

    /// A note follows the name of the database it is for, and a name stays
    /// escaped whether or not it has one.
    #[test]
    fn a_database_can_say_more_of_itself_and_its_name_is_escaped_all_the_same() {
        let locked = ["work".to_string(), "x\ny".to_string()];

        assert_eq!(
            not_scanned_with(&locked, |db| (db == "work")
                .then(|| "2 of them".to_string())),
            "Locked, not scanned: work (2 of them), x\\u000ay \
             (`kpa unlock <database>` first)\n"
        );
        assert_eq!(
            not_scanned_with(&locked, |_| Some("seen".to_string())),
            "Locked, not scanned: work (seen), x\\u000ay (seen) \
             (`kpa unlock <database>` first)\n"
        );
    }

    /// A name from the config can't drive the terminal or leave its line.
    #[test]
    fn a_hostile_name_stays_on_its_line() {
        let line = r#"{"v":3,"ok":true,"db":"x\u001b[2J\ny"}"#;

        assert_eq!(
            locked(&answer(line), Paint::plain()),
            "○ Locked x\\u001b[2J\\u000ay\n"
        );
        assert_eq!(
            unlocked(&answer(line), Paint::plain()),
            "● Unlocked x\\u001b[2J\\u000ay\n"
        );
    }
}
