//! What the menu shows, as data, on any OS: one submenu per database (`Lock`,
//! `Unlock`, only the applicable one enabled), `Lock all`, then `Quit`. A pure
//! function of the databases' [`Snapshot`]s, tested with no menu toolkit; the
//! OS's item turns it into its own menu (`sni.rs`, `macos/item.rs`).

use super::{LastError, any_unlocked};
use crate::databases::Snapshot;

/// What a click on a menu entry does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Action {
    /// Locks the database, or every database for `None`.
    Lock(Option<String>),
    Unlock(String),
    Quit,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Entry {
    Item {
        title: String,
        enabled: bool,
        action: Action,
    },
    Submenu {
        title: String,
        entries: Vec<Entry>,
    },
    Separator,
}

fn item(title: &str, enabled: bool, action: Action) -> Entry {
    Entry::Item {
        title: title.to_string(),
        enabled,
        action,
    }
}

pub(super) fn menu(databases: &[Snapshot], last_error: Option<&LastError>) -> Vec<Entry> {
    let mut entries: Vec<Entry> = databases
        .iter()
        .map(|db| {
            let title = if last_error.is_some_and(|(failed, _)| failed == &db.name) {
                format!("{} (unlock failed)", db.name)
            } else {
                db.name.clone()
            };
            Entry::Submenu {
                title,
                entries: vec![
                    item("Lock", !db.is_locked(), Action::Lock(Some(db.name.clone()))),
                    item("Unlock", db.is_locked(), Action::Unlock(db.name.clone())),
                ],
            }
        })
        .collect();
    if !databases.is_empty() {
        entries.push(Entry::Separator);
    }
    entries.push(item(
        "Lock all",
        any_unlocked(databases),
        Action::Lock(None),
    ));
    entries.push(Entry::Separator);
    entries.push(item("Quit", true, Action::Quit));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frontends::tray::testing::{locked, unlocked};

    fn submenu<'a>(entries: &'a [Entry], title: &str) -> &'a [Entry] {
        entries
            .iter()
            .find_map(|entry| match entry {
                Entry::Submenu { title: t, entries } if t == title => Some(entries.as_slice()),
                _ => None,
            })
            .expect("a submenu with that title")
    }

    fn enabled(entries: &[Entry], label: &str) -> bool {
        entries
            .iter()
            .find_map(|entry| match entry {
                Entry::Item { title, enabled, .. } if title == label => Some(*enabled),
                _ => None,
            })
            .expect("an item with that title")
    }

    #[test]
    fn no_databases_leaves_lock_all_and_quit() {
        assert_eq!(
            menu(&[], None),
            vec![
                item("Lock all", false, Action::Lock(None)),
                Entry::Separator,
                item("Quit", true, Action::Quit),
            ]
        );
    }

    #[test]
    fn a_database_offers_the_one_of_lock_and_unlock_that_applies() {
        let entries = menu(&[locked("personal"), unlocked("work", 3)], None);

        let personal = submenu(&entries, "personal");
        assert!(!enabled(personal, "Lock"));
        assert!(enabled(personal, "Unlock"));
        let work = submenu(&entries, "work");
        assert!(enabled(work, "Lock"));
        assert!(!enabled(work, "Unlock"));
    }

    #[test]
    fn the_entries_name_their_database() {
        let entries = menu(&[locked("personal")], None);

        assert_eq!(
            submenu(&entries, "personal"),
            [
                item("Lock", false, Action::Lock(Some("personal".into()))),
                item("Unlock", true, Action::Unlock("personal".into())),
            ]
        );
    }

    #[test]
    fn lock_all_is_enabled_once_anything_is_unlocked() {
        let all_locked = menu(&[locked("personal")], None);
        let one_open = menu(&[locked("personal"), unlocked("work", 1)], None);

        assert!(!enabled(&all_locked, "Lock all"));
        assert!(enabled(&one_open, "Lock all"));
    }

    #[test]
    fn a_failed_unlock_marks_its_database_only() {
        let error = ("personal".to_string(), "wrong_credentials");

        let entries = menu(&[locked("personal"), locked("work")], Some(&error));

        submenu(&entries, "personal (unlock failed)");
        submenu(&entries, "work");
    }
}
