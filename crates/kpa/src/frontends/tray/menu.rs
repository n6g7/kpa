//! What the menu shows, as data, on any OS: one item per database (`Unlock <name>`
//! while it is locked, `Lock <name>` while it is unlocked), `Lock all`, then
//! `Quit`. A pure
//! function of the databases' [`Snapshot`]s, tested with no menu toolkit; the
//! OS's item turns it into its own menu (`sni.rs`, `macos/item.rs`).

use super::{LastError, any_unlocked};
use kpa_core::databases::Snapshot;

/// What a click on a menu entry does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Action {
    /// Locks the database, or every database for `None`.
    Lock(Option<String>),
    Unlock(String),
    Quit,
}

/// What an entry's icon shows, which each OS draws with one of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Icon {
    /// A database that is locked.
    Locked,
    /// A database that is unlocked.
    Unlocked,
    /// A database whose last unlock failed.
    Failed,
    LockAll,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Entry {
    Item {
        title: String,
        enabled: bool,
        action: Action,
        icon: Option<Icon>,
    },
    Separator,
}

fn item(title: &str, enabled: bool, action: Action, icon: Option<Icon>) -> Entry {
    Entry::Item {
        title: title.to_string(),
        enabled,
        action,
        icon,
    }
}

pub(super) fn menu(databases: &[Snapshot], last_error: Option<&LastError>) -> Vec<Entry> {
    let mut entries: Vec<Entry> = databases
        .iter()
        .map(|db| {
            if db.is_locked() {
                let failed = last_error.is_some_and(|(failed, _)| failed == &db.name);
                let (title, icon) = if failed {
                    (format!("Unlock {} (unlock failed)", db.name), Icon::Failed)
                } else {
                    (format!("Unlock {}", db.name), Icon::Locked)
                };
                item(&title, true, Action::Unlock(db.name.clone()), Some(icon))
            } else {
                let title = format!("Lock {}", db.name);
                item(
                    &title,
                    true,
                    Action::Lock(Some(db.name.clone())),
                    Some(Icon::Unlocked),
                )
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
        Some(Icon::LockAll),
    ));
    entries.push(Entry::Separator);
    entries.push(item("Quit", true, Action::Quit, None));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frontends::tray::testing::{locked, unlocked};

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
                item("Lock all", false, Action::Lock(None), Some(Icon::LockAll)),
                Entry::Separator,
                item("Quit", true, Action::Quit, None),
            ]
        );
    }

    #[test]
    fn a_database_offers_the_one_of_lock_and_unlock_that_applies() {
        let entries = menu(&[locked("personal"), unlocked("work", 3)], None);

        assert_eq!(
            &entries[..2],
            [
                item(
                    "Unlock personal",
                    true,
                    Action::Unlock("personal".into()),
                    Some(Icon::Locked)
                ),
                item(
                    "Lock work",
                    true,
                    Action::Lock(Some("work".into())),
                    Some(Icon::Unlocked)
                ),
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

        assert_eq!(
            &entries[..2],
            [
                item(
                    "Unlock personal (unlock failed)",
                    true,
                    Action::Unlock("personal".into()),
                    Some(Icon::Failed)
                ),
                item(
                    "Unlock work",
                    true,
                    Action::Unlock("work".into()),
                    Some(Icon::Locked)
                ),
            ]
        );
    }

    #[test]
    fn an_unlocked_database_shows_no_failure() {
        let error = ("work".to_string(), "wrong_credentials");

        let entries = menu(&[unlocked("work", 1)], Some(&error));

        assert_eq!(
            entries[0],
            item(
                "Lock work",
                true,
                Action::Lock(Some("work".into())),
                Some(Icon::Unlocked)
            )
        );
    }
}
