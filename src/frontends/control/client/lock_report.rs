//! What `kpa lock` prints: the line that says what it locked, with the
//! mark `kpa status` gives a locked database.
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

pub fn render(locked: &Locked, paint: Paint) -> String {
    let what = match &locked.db {
        Some(db) => paint.bold(db),
        None => "every database".to_string(),
    };
    format!("{} {what}\n", paint.yellow("○ Locked"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locked(line: &str) -> Locked {
        serde_json::from_str(line).expect("a lock answer")
    }

    #[test]
    fn one_database_is_named() {
        assert_eq!(
            render(
                &locked(r#"{"v":3,"ok":true,"db":"personal"}"#),
                Paint::plain()
            ),
            "○ Locked personal\n"
        );
    }

    #[test]
    fn locking_all_says_so() {
        assert_eq!(
            render(&locked(r#"{"v":3,"ok":true}"#), Paint::plain()),
            "○ Locked every database\n"
        );
    }

    #[test]
    fn colour_marks_the_state_and_the_name() {
        assert_eq!(
            render(&locked(r#"{"v":3,"ok":true,"db":"a"}"#), Paint::colour()),
            "\x1b[33m○ Locked\x1b[0m \x1b[1ma\x1b[0m\n"
        );
    }

    /// A name from the config can't drive the terminal or leave its line.
    #[test]
    fn a_hostile_name_stays_on_its_line() {
        assert_eq!(
            render(
                &locked(r#"{"v":3,"ok":true,"db":"x\u001b[2J\ny"}"#),
                Paint::plain()
            ),
            "○ Locked x\\u001b[2J\\u000ay\n"
        );
    }
}
