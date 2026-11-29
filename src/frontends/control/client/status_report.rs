//! What `kpa status` prints: one line per configured database, with its lock
//! state and, once unlocked, how many entries it holds.
//!
//! Pure: the status and the colouring in, text out. Database names go
//! through `output::Paint`, which escapes them (`docs/threat-model.md`
//! T-13), so the colour codes are the only escape sequences in the text.

use crate::frontends::control::proto::{DatabaseStatus, StatusResponse};
use crate::output::Paint;

const UNLOCKED: &str = "● unlocked";
const LOCKED: &str = "○ locked";

/// What a `can_copy` of `false` means for the person reading: the daemon
/// would refuse a `copy` from here (`docs/headless.md` § 5).
const NO_COPY: &str = "Copying is unavailable from here: this is not the desktop, or its screen \
                       is locked.";

pub fn render(status: &StatusResponse, paint: Paint) -> String {
    if status.databases.is_empty() {
        return format!("{}\n", paint.dim("No databases configured."));
    }

    // Padding is measured on the escaped name, before it is coloured.
    let width = status
        .databases
        .iter()
        .map(|db| Paint::plain().bold(&db.name).chars().count())
        .max()
        .unwrap_or(0);

    let mut out = String::new();
    for db in &status.databases {
        let name = Paint::plain().bold(&db.name);
        let padding = " ".repeat(width - name.chars().count());
        out.push_str(&paint.bold(&db.name));
        out.push_str(&padding);
        out.push_str("  ");
        out.push_str(&state(db, paint));
        out.push('\n');
    }
    if !status.can_copy {
        out.push('\n');
        out.push_str(&paint.yellow(NO_COPY));
        out.push('\n');
    }
    out
}

fn state(db: &DatabaseStatus, paint: Paint) -> String {
    if db.locked {
        return paint.yellow(LOCKED);
    }
    let unlocked = paint.green(UNLOCKED);
    match db.entries {
        Some(1) => format!("{unlocked}  {}", paint.dim("1 entry")),
        Some(n) => format!("{unlocked}  {}", paint.dim(&format!("{n} entries"))),
        None => unlocked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(name: &str, locked: bool, entries: Option<usize>) -> DatabaseStatus {
        DatabaseStatus {
            name: name.to_string(),
            locked,
            entries,
        }
    }

    fn status(databases: Vec<DatabaseStatus>, can_copy: bool) -> StatusResponse {
        StatusResponse {
            databases,
            version: "0.0.0".to_string(),
            can_copy,
        }
    }

    #[test]
    fn each_database_gets_a_line_and_the_states_line_up() {
        let status = status(
            vec![
                db("personal", false, Some(42)),
                db("work", true, None),
                db("empty", false, Some(0)),
                db("one", false, Some(1)),
            ],
            true,
        );

        assert_eq!(
            render(&status, Paint::plain()),
            "personal  ● unlocked  42 entries\n\
             work      ○ locked\n\
             empty     ● unlocked  0 entries\n\
             one       ● unlocked  1 entry\n"
        );
    }

    #[test]
    fn colour_marks_the_state_and_keeps_the_columns() {
        let status = status(vec![db("a", false, Some(2)), db("bbb", true, None)], true);

        assert_eq!(
            render(&status, Paint::colour()),
            "\x1b[1ma\x1b[0m    \x1b[32m● unlocked\x1b[0m  \x1b[2m2 entries\x1b[0m\n\
             \x1b[1mbbb\x1b[0m  \x1b[33m○ locked\x1b[0m\n"
        );
    }

    #[test]
    fn a_copy_that_would_fail_is_said_so() {
        let text = render(&status(vec![db("a", true, None)], false), Paint::plain());

        assert!(text.ends_with(&format!("\n{NO_COPY}\n")), "{text}");
    }

    #[test]
    fn no_databases_is_said_so() {
        assert_eq!(
            render(&status(vec![], true), Paint::plain()),
            "No databases configured.\n"
        );
    }

    /// A name from the config can't drive the terminal or leave its line.
    #[test]
    fn a_hostile_name_stays_on_its_line() {
        let text = render(
            &status(vec![db("x\x1b[2J\ny", true, None)], true),
            Paint::plain(),
        );

        assert_eq!(text, "x\\u001b[2J\\u000ay  ○ locked\n");
    }
}
