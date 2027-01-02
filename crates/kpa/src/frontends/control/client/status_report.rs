//! What `kpa status` prints: one line per configured database, with its lock
//! state and, once unlocked, how many entries it holds.
//!
//! Pure: the status and the colouring in, text out. Database names go
//! through `output::Paint`, which escapes them (`docs/threat-model.md`
//! T-13), so the colour codes are the only escape sequences in the text.

use std::fmt::Display;
use std::time::Duration;

use chrono::{DateTime, TimeZone};

use crate::frontends::control::proto::{DatabaseStatus, StatusResponse};
use crate::output::Paint;

const UNLOCKED: &str = "● unlocked";
const LOCKED: &str = "○ locked";

/// What a `can_copy` of `false` means for the person reading: the daemon
/// would refuse a `copy` from here (`docs/headless.md` § 5).
const NO_COPY: &str = "Copying is unavailable from here: this is not the desktop, or its screen \
                       is locked.";

/// `now` is where the time of a quick unlock's end is counted from, in the
/// zone it is shown in.
pub fn render<Tz>(status: &StatusResponse, paint: Paint, now: DateTime<Tz>) -> String
where
    Tz: TimeZone,
    Tz::Offset: Display,
{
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
        if let Some(quick) = db.quick_unlock {
            out.push_str("  ");
            out.push_str(&paint.dim(&quick_until(&now, Duration::from_secs(quick.expires_in))));
        }
        out.push('\n');
    }
    if !status.can_copy {
        out.push('\n');
        out.push_str(&paint.yellow(NO_COPY));
        out.push('\n');
    }
    out
}

/// `quick unlock until 14:32`: the time of day, with the weekday if it is not
/// today, or the date from a week away, where the weekday comes round again.
fn quick_until<Tz>(now: &DateTime<Tz>, expires_in: Duration) -> String
where
    Tz: TimeZone,
    Tz::Offset: Display,
{
    let end = chrono::Duration::from_std(expires_in)
        .ok()
        .and_then(|left| now.clone().checked_add_signed(left));
    let Some(end) = end else {
        return "quick unlock".to_string();
    };
    let days = end.date_naive() - now.date_naive();
    let shown = match days.num_days() {
        0 => end.format("%H:%M"),
        1..=6 => end.format("%a %H:%M"),
        _ => end.format("%-d %b %H:%M"),
    };
    format!("quick unlock until {shown}")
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
    use chrono::TimeZone;

    use super::*;
    use crate::frontends::control::proto::QuickUnlockStatus;

    fn db(name: &str, locked: bool, entries: Option<usize>) -> DatabaseStatus {
        DatabaseStatus {
            name: name.to_string(),
            locked,
            entries,
            quick_unlock: None,
        }
    }

    /// 22:30 on a December day.
    fn now() -> DateTime<chrono::Utc> {
        chrono::Utc
            .with_ymd_and_hms(2026, 12, 22, 22, 30, 0)
            .single()
            .expect("a time")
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
            render(&status, Paint::plain(), now()),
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
            render(&status, Paint::colour(), now()),
            "\x1b[1ma\x1b[0m    \x1b[32m● unlocked\x1b[0m  \x1b[2m2 entries\x1b[0m\n\
             \x1b[1mbbb\x1b[0m  \x1b[33m○ locked\x1b[0m\n"
        );
    }

    #[test]
    fn a_copy_that_would_fail_is_said_so() {
        let text = render(
            &status(vec![db("a", true, None)], false),
            Paint::plain(),
            now(),
        );

        assert!(text.ends_with(&format!("\n{NO_COPY}\n")), "{text}");
    }

    #[test]
    fn a_database_with_a_quick_unlock_says_until_when() {
        let mut locked = db("work", true, None);
        locked.quick_unlock = Some(QuickUnlockStatus { expires_in: 3600 });
        let mut later = db("home", true, None);
        later.quick_unlock = Some(QuickUnlockStatus {
            expires_in: 8 * 3600,
        });
        let mut huge = db("far", true, None);
        huge.quick_unlock = Some(QuickUnlockStatus {
            expires_in: u64::MAX,
        });

        assert_eq!(
            render(
                &status(vec![locked, later, huge], true),
                Paint::plain(),
                now()
            ),
            "work  ○ locked  quick unlock until 23:30\n\
             home  ○ locked  quick unlock until Wed 06:30\n\
             far   ○ locked  quick unlock\n"
        );
    }

    /// From a week away the weekday alone would name the wrong day.
    #[test]
    fn a_quick_unlock_that_ends_a_week_away_names_the_date() {
        let ends_in = |days: u64| quick_until(&now(), Duration::from_secs(days * 24 * 3600));
        assert_eq!(ends_in(6), "quick unlock until Mon 22:30");
        assert_eq!(ends_in(7), "quick unlock until 29 Dec 22:30");
        assert_eq!(ends_in(12), "quick unlock until 3 Jan 22:30");
    }

    #[test]
    fn no_databases_is_said_so() {
        assert_eq!(
            render(&status(vec![], true), Paint::plain(), now()),
            "No databases configured.\n"
        );
    }

    /// A name from the config can't drive the terminal or leave its line.
    #[test]
    fn a_hostile_name_stays_on_its_line() {
        let text = render(
            &status(vec![db("x\x1b[2J\ny", true, None)], true),
            Paint::plain(),
            now(),
        );

        assert_eq!(text, "x\\u001b[2J\\u000ay  ○ locked\n");
    }
}
