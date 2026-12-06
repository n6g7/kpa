//! What `kpa lock` and `kpa unlock` print: the line that says what they
//! locked or unlocked, with the mark `kpa status` gives that state.
//!
//! Pure: the answer and the colouring in, text out. The database name goes
//! through `output::Paint`, which escapes it (`docs/threat-model.md` T-13).

use crate::output::Paint;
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
