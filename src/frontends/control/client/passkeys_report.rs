//! What `kpa passkeys` prints: the passkeys the unlocked databases hold by
//! site and account, the entries skipped and why, and the databases that were
//! not read.
//!
//! Pure: a report in, text out. Cells go through `output::Table`, which
//! escapes them, and so does the sentence that names the databases not read,
//! with how many passkeys each held at its last unlock where kpa kept that
//! (`docs/threat-model.md` T-13).

use super::lock_report;
use crate::frontends::control::proto::PasskeysReport;
use crate::output::{MAX_CELL_LEN, Table, escape_one_line, render_columns};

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
        sections.push(render_columns(HEADER, BRIEF, full, rows));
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

    if !report.not_served.is_empty() {
        let names: Vec<String> = report
            .not_served
            .iter()
            .map(|db| escape_one_line(db, MAX_CELL_LEN))
            .collect();
        sections.push(format!(
            "Not served, without serve_passkeys: {}\n",
            names.join(", ")
        ));
    }

    if !report.locked.is_empty() {
        let names: Vec<String> = report
            .locked
            .iter()
            .map(|db| {
                let name = escape_one_line(db, MAX_CELL_LEN);
                match report.at_last_unlock.get(db) {
                    Some(1) => format!("{name} (1 passkey at its last unlock)"),
                    Some(count) => format!("{name} ({count} passkeys at its last unlock)"),
                    None => name,
                }
            })
            .collect();
        sections.push(lock_report::not_scanned_named(&names));
    }
    sections.join("\n")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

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
            not_served: vec!["work".to_string(), "spare".to_string()],
            locked: vec!["archive".to_string(), "spare".to_string()],
            at_last_unlock: BTreeMap::from([("archive".to_string(), 3)]),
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
             Not served, without serve_passkeys: work, spare\n\
             \n\
             Locked, not scanned: archive (3 passkeys at its last unlock), spare \
             (`kpa unlock <database>` first)\n"
        );
    }

    /// A locked database says how many passkeys it held at its last unlock
    /// where kpa kept that, and says nothing where it didn't: one passkey and
    /// none are counted too.
    #[test]
    fn a_locked_database_says_how_many_passkeys_it_held_when_kpa_kept_it() {
        let report = PasskeysReport {
            locked: vec![
                "one".to_string(),
                "none".to_string(),
                "many".to_string(),
                "unknown".to_string(),
            ],
            at_last_unlock: BTreeMap::from([
                ("one".to_string(), 1),
                ("none".to_string(), 0),
                ("many".to_string(), 12),
            ]),
            ..PasskeysReport::default()
        };

        assert_eq!(
            render(&report, false),
            "No passkeys found.\n\n\
             Locked, not scanned: one (1 passkey at its last unlock), \
             none (0 passkeys at its last unlock), \
             many (12 passkeys at its last unlock), unknown \
             (`kpa unlock <database>` first)\n"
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
            not_served: vec![hostile.to_string()],
            locked: vec![hostile.to_string()],
            at_last_unlock: BTreeMap::from([(hostile.to_string(), 2)]),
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
