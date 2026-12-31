//! What `kpa passkeys` prints: the passkeys the unlocked databases hold by
//! site and account, the entries skipped and why, and the databases that were
//! not read; or, on request, a `[[database.passkey]]` block per site and
//! database to paste into the config.
//!
//! Pure: a report in, text out. Cells go through `output::Table`, which
//! escapes them, and so does the sentence that names the databases not read,
//! with how many passkeys each held at its last unlock where kpa kept that
//! (`docs/threat-model.md` T-13). A block's lines are built from
//! `escape_one_line`, and its site from `quoted`, which escapes what a TOML
//! string needs.

use std::fmt::Write as _;

use super::lock_report;
use crate::frontends::control::proto::{PasskeysReport, WirePasskey};
use crate::output::{MAX_CELL_LEN, Table, escape_one_line, quoted, render_columns};

/// A passkey whose site the user marked protected.
const PROTECTED: &str = "(protected)";

/// A passkey or a skipped entry without a title.
const UNTITLED: &str = "(untitled)";

/// The most bytes a host name has, which is what a site the scan found is, so
/// a block never cuts one: pasted, it would match no passkey.
const MAX_SITE_LEN: usize = 253;

/// The table's columns, in order: what a passkey is, by site, account and
/// database, and with `full` the entry's title, the key's algorithm, how a
/// sign-in with it is approved and whether a page that waits is answered.
const HEADER: [&str; 7] = [
    "SITE",
    "ACCOUNT",
    "DATABASE",
    "TITLE",
    "ALGORITHM",
    "CONFIRM",
    "AUTOFILL",
];
const BRIEF: [usize; 3] = [0, 1, 2];

/// `toml` shows only the blocks, for a file. Without `full` the table keeps to
/// site, account and database.
pub fn render(report: &PasskeysReport, toml: bool, full: bool) -> String {
    if toml {
        return blocks(report);
    }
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
                passkey.confirm.as_str(),
                if passkey.autofill { "true" } else { "false" },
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
        sections.push(lock_report::not_scanned_with(&report.locked, |db| {
            report.at_last_unlock.get(db).map(|count| match count {
                1 => "1 passkey at its last unlock".to_string(),
                count => format!("{count} passkeys at its last unlock"),
            })
        }));
    }
    sections.join("\n")
}

/// One `[[database.passkey]]` block per site and database, under a comment
/// naming the database it belongs under: a table joins the last `[[database]]`
/// above it. Each shows the `confirm` and `autofill` in force, which a paste
/// leaves as they are; a site that has several accounts in a database is one
/// block. A database that doesn't set `serve_passkeys` says it must before the
/// blocks are pasted there. A passkey whose site the user marked protected has
/// no block, since its site can't be named, and the database's group says how
/// many.
fn blocks(report: &PasskeysReport) -> String {
    let mut databases: Vec<&str> = Vec::new();
    for passkey in &report.passkeys {
        if !databases.contains(&passkey.db.as_str()) {
            databases.push(&passkey.db);
        }
    }
    let mut out = String::new();
    for (n, db) in databases.into_iter().enumerate() {
        if n > 0 {
            out.push('\n');
        }
        let served = !report.not_served.iter().any(|name| name == db);
        let _ = writeln!(
            out,
            "# Paste under [[database]] {}{}:",
            one_line(db),
            if served {
                ""
            } else {
                ", which must set serve_passkeys = true"
            }
        );
        let passkeys: Vec<&WirePasskey> = report.passkeys.iter().filter(|p| p.db == db).collect();
        let mut sites: Vec<&WirePasskey> = Vec::new();
        for passkey in &passkeys {
            if passkey.site.is_some()
                && !sites
                    .iter()
                    .any(|listed| listed.site.as_deref() == passkey.site.as_deref())
            {
                sites.push(passkey);
            }
        }
        for passkey in sites {
            let _ = write!(
                out,
                "\n[[database.passkey]]\n\
                 relying_party = \"{}\"\n\
                 confirm = \"{}\"   # \"always\", \"once\" or \"never\"\n\
                 autofill = {}   # true answers a page of the site that waits for a passkey\n",
                quoted(passkey.site.as_deref().unwrap_or_default(), MAX_SITE_LEN),
                passkey.confirm,
                passkey.autofill,
            );
        }
        match passkeys.iter().filter(|p| p.site.is_none()).count() {
            0 => {}
            1 => out.push_str("\n# 1 passkey whose site id is marked protected is not listed\n"),
            count => {
                let _ = write!(
                    out,
                    "\n# {count} passkeys whose site ids are marked protected are not listed\n"
                );
            }
        }
    }
    out
}

fn one_line(text: &str) -> String {
    escape_one_line(text, MAX_CELL_LEN)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use uuid::Uuid;

    use super::*;
    use crate::config::{Config, Confirm, PasskeySettings};
    use crate::frontends::control::proto::WireSkippedPasskey;

    fn passkey(db: &str, site: Option<&str>, account: &str) -> WirePasskey {
        WirePasskey {
            db: db.to_string(),
            entry: Uuid::from_u128(1),
            site: site.map(str::to_string),
            account: account.to_string(),
            title: Some("GitHub".to_string()),
            algorithm: "ES256".to_string(),
            confirm: Confirm::Always,
            autofill: false,
        }
    }

    fn confirming(passkey: WirePasskey, confirm: Confirm) -> WirePasskey {
        WirePasskey { confirm, ..passkey }
    }

    fn autofilling(passkey: WirePasskey) -> WirePasskey {
        WirePasskey {
            autofill: true,
            ..passkey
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
            render(&report, false, false),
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
            render(&report, false, false),
            "No passkeys found.\n\n\
             Locked, not scanned: one (1 passkey at its last unlock), \
             none (0 passkeys at its last unlock), \
             many (12 passkeys at its last unlock), unknown \
             (`kpa unlock <database>` first)\n"
        );
    }

    /// With `--full` the table has the entry's title, the key's algorithm, how a
    /// sign-in with the passkey is approved and whether a page that waits is
    /// answered too.
    #[test]
    fn full_adds_the_title_the_algorithm_the_confirm_and_the_autofill() {
        let report = PasskeysReport {
            passkeys: vec![
                passkey("personal", Some("github.com"), "alice"),
                WirePasskey {
                    title: None,
                    algorithm: "EdDSA".to_string(),
                    ..autofilling(confirming(
                        passkey("personal", Some("example.org"), "bob"),
                        Confirm::Once,
                    ))
                },
                confirming(passkey("work", None, "a.martin"), Confirm::Never),
            ],
            ..PasskeysReport::default()
        };

        assert_eq!(
            render(&report, false, true),
            "SITE         ACCOUNT   DATABASE  TITLE       ALGORITHM  CONFIRM  AUTOFILL\n\
             github.com   alice     personal  GitHub      ES256      always   false\n\
             example.org  bob       personal  (untitled)  EdDSA      once     true\n\
             (protected)  a.martin  work      GitHub      ES256      never    false\n"
        );
    }

    /// A report from a daemon that doesn't send `confirm`, which approves every
    /// sign-in as `"always"` says, reads as `"always"`, and one that doesn't
    /// send `autofill` reads as `false`.
    #[test]
    fn a_report_without_confirm_or_autofill_reads_as_always_and_false() {
        let report: PasskeysReport = serde_json::from_str(
            r#"{"passkeys":[{"db":"personal","entry":"00000000-0000-0000-0000-000000000001",
                "site":"github.com","account":"alice","algorithm":"ES256"}],"skipped":[]}"#,
        )
        .expect("an older daemon's report");

        assert_eq!(report.passkeys[0].confirm, Confirm::Always);
        assert!(!report.passkeys[0].autofill);
        assert!(render(&report, false, true).ends_with("ES256      always   false\n"));
    }

    /// The report says what is in force on the wire, in the words of the
    /// config.
    #[test]
    fn the_wire_carries_the_confirm_and_autofill_in_the_words_of_the_config() {
        let wire = serde_json::to_value(autofilling(confirming(
            passkey("personal", Some("github.com"), "alice"),
            Confirm::Once,
        )))
        .expect("serializes");

        assert_eq!(wire["confirm"], "once");
        assert_eq!(wire["autofill"], true);
        assert_eq!(wire["site"], "github.com");
        // The database, entry, site, account, title, algorithm, confirm and
        // autofill: never a credential id, a user handle or a key.
        assert_eq!(wire.as_object().map(|object| object.len()), Some(8));
    }

    /// With `--toml`, one block for each site in each database, under a comment
    /// naming the database, with the `confirm` and `autofill` in force: a site
    /// with several accounts is one block, a database that doesn't serve
    /// passkeys says it must, and a passkey whose site is protected is counted
    /// and not named.
    #[test]
    fn toml_is_one_block_per_site_and_database() {
        let report = PasskeysReport {
            passkeys: vec![
                passkey("personal", Some("github.com"), "alice"),
                autofilling(confirming(
                    passkey("personal", Some("git.example.org"), "alice-ci"),
                    Confirm::Once,
                )),
                passkey("personal", Some("github.com"), "alice-two"),
                passkey("personal", None, "hidden"),
                confirming(
                    passkey("work", Some("gitlab.com"), "a.martin"),
                    Confirm::Never,
                ),
                passkey("work", None, "hidden"),
                passkey("work", None, "hidden too"),
            ],
            not_served: vec!["work".to_string()],
            ..PasskeysReport::default()
        };

        assert_eq!(
            render(&report, true, false),
            "# Paste under [[database]] personal:\n\
             \n\
             [[database.passkey]]\n\
             relying_party = \"github.com\"\n\
             confirm = \"always\"   # \"always\", \"once\" or \"never\"\n\
             autofill = false   # true answers a page of the site that waits for a passkey\n\
             \n\
             [[database.passkey]]\n\
             relying_party = \"git.example.org\"\n\
             confirm = \"once\"   # \"always\", \"once\" or \"never\"\n\
             autofill = true   # true answers a page of the site that waits for a passkey\n\
             \n\
             # 1 passkey whose site id is marked protected is not listed\n\
             \n\
             # Paste under [[database]] work, which must set serve_passkeys = true:\n\
             \n\
             [[database.passkey]]\n\
             relying_party = \"gitlab.com\"\n\
             confirm = \"never\"   # \"always\", \"once\" or \"never\"\n\
             autofill = false   # true answers a page of the site that waits for a passkey\n\
             \n\
             # 2 passkeys whose site ids are marked protected are not listed\n"
        );
    }

    /// `--full` has nothing to add to blocks, and a database with only
    /// protected passkeys has its note and no block; with no passkey there is
    /// nothing to print.
    #[test]
    fn toml_ignores_full_and_has_nothing_for_no_passkey() {
        let report = PasskeysReport {
            passkeys: vec![passkey("personal", None, "hidden")],
            ..PasskeysReport::default()
        };

        assert_eq!(
            render(&report, true, false),
            "# Paste under [[database]] personal:\n\
             \n\
             # 1 passkey whose site id is marked protected is not listed\n"
        );
        assert_eq!(render(&report, true, true), render(&report, true, false));
        assert_eq!(render(&PasskeysReport::default(), true, false), "");
    }

    /// What `--toml` prints for a database, pasted under a `[[database]]` that
    /// serves passkeys, is a config, and gives the `confirm` and `autofill` it
    /// printed back.
    #[test]
    fn the_blocks_are_config_that_gives_the_printed_settings_back() {
        let sites = [
            ("github.com", Confirm::Always, false),
            ("git.example.org", Confirm::Once, true),
            ("gitlab.com", Confirm::Never, false),
            ("example.org", Confirm::Never, true),
        ];
        let report = PasskeysReport {
            passkeys: sites
                .iter()
                .map(|(site, confirm, autofill)| WirePasskey {
                    autofill: *autofill,
                    ..confirming(passkey("personal", Some(site), "a"), *confirm)
                })
                .collect(),
            ..PasskeysReport::default()
        };
        let printed = render(&report, true, false);
        let pasted = format!(
            "[passkeys]\nconfirm_prompt = [\"x\"]\n\n\
             [[database]]\nname = \"personal\"\npath = \"/p.kdbx\"\nserve_passkeys = true\n\n\
             {printed}"
        );

        let config = Config::parse(&pasted).expect("the blocks parse");

        config
            .validate(std::path::Path::new("config.toml"))
            .expect("the blocks validate");
        for (site, confirm, autofill) in sites {
            assert_eq!(
                config.databases[0].passkey_settings(site),
                PasskeySettings { confirm, autofill },
                "{site}"
            );
        }
        assert_eq!(config.databases[0].passkeys.len(), 4);
    }

    #[test]
    fn no_passkeys_says_so() {
        assert_eq!(
            render(&PasskeysReport::default(), false, false),
            "No passkeys found.\n"
        );
        let locked = PasskeysReport {
            locked: vec!["archive".to_string()],
            ..PasskeysReport::default()
        };
        assert_eq!(
            render(&locked, false, false),
            "No passkeys found.\n\n\
             Locked, not scanned: archive (`kpa unlock <database>` first)\n"
        );
    }

    /// Text from a database can't drive the terminal or leave its line, in a cell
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

        for (toml, full) in [(false, false), (false, true), (true, false)] {
            let text = render(&report, toml, full);
            assert!(!text.contains('\u{9b}') && !text.contains('\u{202e}'));
            assert!(!text.contains('\t'));
            // Table lines and the sentence, nothing from the text on a line of
            // its own.
            assert!(text.lines().all(|line| !line.starts_with('y')), "{text}");
        }
    }

    /// A host name has up to 253 bytes, and a block names it whole: cut, it
    /// would match no passkey once pasted.
    #[test]
    fn a_site_of_the_longest_host_name_is_in_its_block_whole() {
        let site = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(site.len(), 253);
        let report = PasskeysReport {
            passkeys: vec![confirming(
                passkey("personal", Some(&site), "alice"),
                Confirm::Never,
            )],
            ..PasskeysReport::default()
        };

        let printed = render(&report, true, false);

        assert!(
            printed.contains(&format!("relying_party = \"{site}\"\n")),
            "{printed}"
        );
        let pasted = format!(
            "[passkeys]\nconfirm_prompt = [\"x\"]\n\n\
             [[database]]\nname = \"personal\"\npath = \"/p.kdbx\"\nserve_passkeys = true\n\n\
             {printed}"
        );
        let config = Config::parse(&pasted).expect("the block parses");
        config
            .validate(std::path::Path::new("config.toml"))
            .expect("the block validates");
        assert_eq!(
            config.databases[0].passkey_settings(&site).confirm,
            Confirm::Never
        );
    }
}
