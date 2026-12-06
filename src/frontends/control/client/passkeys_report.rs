//! What `kpa passkeys` prints (`docs/passkeys.md` § 7): the passkeys the
//! unlocked databases hold by site and account, the entries skipped and why,
//! and the databases that were not read.
//!
//! Pure: a report in, text out. Cells go through `output::Table`, which
//! escapes them; the rest of a line is built from `escape_one_line`
//! (`docs/threat-model.md` T-13).

use crate::frontends::control::proto::PasskeysReport;
use crate::output::{Table, escape_one_line};

/// Longest escaped database name in a sentence.
const MAX_TEXT_LEN: usize = 128;

/// A passkey whose site the user marked protected.
const PROTECTED: &str = "(protected)";

/// A passkey or a skipped entry without a title.
const UNTITLED: &str = "(untitled)";

/// The table's columns, in order: what a passkey is, by site, account and
/// database, and with `full` the entry's title and the key's algorithm.
const HEADER: [&str; 5] = ["SITE", "ACCOUNT", "DATABASE", "TITLE", "ALGORITHM"];
const BRIEF: [usize; 3] = [0, 1, 2];

pub fn render(report: &PasskeysReport, full: bool) -> String {
    let mut sections = Vec::new();

    if report.passkeys.is_empty() {
        sections.push("No passkeys found.\n".to_string());
    } else {
        let rows = report.passkeys.iter().map(|passkey| {
            [
                passkey.site.as_deref().unwrap_or(PROTECTED),
                passkey.account.as_str(),
                passkey.db.as_str(),
                passkey.title.as_deref().unwrap_or(UNTITLED),
                passkey.algorithm.as_str(),
            ]
        });
        sections.push(if full {
            let mut table = Table::new(HEADER);
            rows.for_each(|row| table.row(row));
            table.render()
        } else {
            let mut table = Table::new(BRIEF.map(|column| HEADER[column]));
            rows.for_each(|row| table.row(BRIEF.map(|column| row[column])));
            table.render()
        });
    }

    if !report.skipped.is_empty() {
        let mut table = Table::new(["DATABASE", "ENTRY", "REASON"]);
        for skipped in &report.skipped {
            // An entry with no title is named by its uuid, which `kpa list`
            // shows.
            let entry = skipped
                .title
                .clone()
                .unwrap_or_else(|| skipped.entry.to_string());
            table.row([&skipped.db, &entry, &skipped.reason]);
        }
        sections.push(format!("Skipped:\n{}", table.render()));
    }

    if !report.locked.is_empty() {
        let names: Vec<String> = report
            .locked
            .iter()
            .map(|db| escape_one_line(db, MAX_TEXT_LEN))
            .collect();
        sections.push(format!(
            "Locked, not scanned: {} (`kpa unlock <database>` first)\n",
            names.join(", ")
        ));
    }
    sections.join("\n")
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::frontends::control::proto::{WirePasskey, WireSkippedPasskey};

    fn passkey(db: &str, site: Option<&str>, account: &str) -> WirePasskey {
        WirePasskey {
            db: db.to_string(),
            entry: Uuid::from_u128(1),
            site: site.map(str::to_string),
            account: account.to_string(),
            title: Some("GitHub".to_string()),
            algorithm: "ES256".to_string(),
        }
    }

    fn skipped(db: &str, title: Option<&str>, reason: &str) -> WireSkippedPasskey {
        WireSkippedPasskey {
            db: db.to_string(),
            entry: Uuid::from_u128(2),
            title: title.map(str::to_string),
            reason: reason.to_string(),
        }
    }

    #[test]
    fn lists_passkeys_skipped_entries_and_locked_databases() {
        let report = PasskeysReport {
            passkeys: vec![
                passkey("personal", Some("github.com"), "alice"),
                passkey("personal", Some("git.example.org"), "alice-ci"),
                passkey("work", None, "a.martin"),
            ],
            skipped: vec![
                skipped(
                    "personal",
                    Some("Old forum"),
                    "an algorithm kpa doesn't sign with",
                ),
                skipped("work", None, "a site id that is an IP address"),
            ],
            locked: vec!["archive".to_string(), "spare".to_string()],
        };

        assert_eq!(
            render(&report, false),
            "SITE             ACCOUNT   DATABASE\n\
             github.com       alice     personal\n\
             git.example.org  alice-ci  personal\n\
             (protected)      a.martin  work\n\
             \n\
             Skipped:\n\
             DATABASE  ENTRY                                 REASON\n\
             personal  Old forum                             an algorithm kpa doesn't sign with\n\
             work      00000000-0000-0000-0000-000000000002  a site id that is an IP address\n\
             \n\
             Locked, not scanned: archive, spare (`kpa unlock <database>` first)\n"
        );
    }

    /// With `--full` the table has the entry's title and the key's algorithm
    /// too.
    #[test]
    fn full_adds_the_title_and_the_algorithm() {
        let report = PasskeysReport {
            passkeys: vec![
                passkey("personal", Some("github.com"), "alice"),
                WirePasskey {
                    title: None,
                    algorithm: "EdDSA".to_string(),
                    ..passkey("personal", Some("example.org"), "bob")
                },
            ],
            ..PasskeysReport::default()
        };

        assert_eq!(
            render(&report, true),
            "SITE         ACCOUNT  DATABASE  TITLE       ALGORITHM\n\
             github.com   alice    personal  GitHub      ES256\n\
             example.org  bob      personal  (untitled)  EdDSA\n"
        );
    }

    #[test]
    fn no_passkeys_says_so() {
        assert_eq!(
            render(&PasskeysReport::default(), false),
            "No passkeys found.\n"
        );
        let locked = PasskeysReport {
            locked: vec!["archive".to_string()],
            ..PasskeysReport::default()
        };
        assert_eq!(
            render(&locked, false),
            "No passkeys found.\n\n\
             Locked, not scanned: archive (`kpa unlock <database>` first)\n"
        );
    }

    /// Text from a vault can't drive the terminal or leave its line, in a cell
    /// or in the sentence of locked databases.
    #[test]
    fn hostile_text_is_escaped_and_cannot_leave_its_line() {
        let hostile = "x\ny\u{9b}c\u{202e}\t";
        let report = PasskeysReport {
            passkeys: vec![passkey(hostile, Some(hostile), hostile)],
            skipped: vec![skipped(hostile, Some(hostile), hostile)],
            locked: vec![hostile.to_string()],
        };

        for full in [false, true] {
            let text = render(&report, full);
            assert!(!text.contains('\u{9b}') && !text.contains('\u{202e}'));
            assert!(!text.contains('\t'));
            // Table lines and the sentence, nothing from the text on a line of
            // its own.
            assert!(text.lines().all(|line| !line.starts_with('y')), "{text}");
        }
    }
}
