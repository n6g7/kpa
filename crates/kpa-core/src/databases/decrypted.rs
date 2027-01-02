//! A decrypted database that wipes what it holds when it is dropped
//! (`docs/threat-model.md` G-6, T-9).
//!
//! `keepass` keeps a protected value in a `SecretBox`, which is wiped when it
//! drops, but an unprotected one is a plain `String` or `Vec`, freed with its
//! plaintext in place, and a database drops on every lock, on an unlock
//! thrown away and on a reload. [`Decrypted`] owns the database and wipes
//! every unprotected field value and attachment in place first. What it can't
//! reach is an entry's old versions: `keepass` gives no mutable access to an
//! entry's history, so their unprotected values are freed as they are.

use std::ops::Deref;

use keepass::Database;
use keepass::db::Value;
use zeroize::Zeroize;

/// A decrypted `keepass` database, read through `Deref`, wiped on drop.
pub struct Decrypted {
    db: Database,
}

impl Decrypted {
    pub(super) fn new(db: Database) -> Decrypted {
        Decrypted { db }
    }
}

impl Deref for Decrypted {
    type Target = Database;

    fn deref(&self) -> &Database {
        &self.db
    }
}

impl Drop for Decrypted {
    fn drop(&mut self) {
        wipe(&mut self.db);
    }
}

/// Overwrites, in place, every unprotected field value of every entry and
/// every unprotected attachment in the database's pool, whichever entry or
/// old version refers to it. A protected value is left to its
/// `SecretBox`, which wipes it when it drops, and an entry's history isn't
/// reachable (see the module docs).
fn wipe(db: &mut Database) {
    db.foreach_entry_mut(|mut entry| {
        for value in entry.fields.values_mut() {
            if let Value::Unprotected(text) = value {
                text.zeroize();
            }
        }
    });
    db.foreach_attachment_mut(|mut attachment| {
        if let Value::Unprotected(bytes) = &mut attachment.data {
            bytes.zeroize();
        }
    });
}

#[cfg(test)]
mod tests {
    use keepass::db::fields;

    use super::*;

    /// The value of `key` on the database's one entry, protected or not.
    fn field(db: &Database, key: &str) -> Option<String> {
        let entry = db.iter_all_entries().next().expect("the one entry");
        entry.fields.get(key).map(|value| value.get().clone())
    }

    /// A database with an entry of unprotected and protected fields and
    /// attachments, whose password has been changed since, and whose
    /// attachment was replaced: the old values are in its history.
    fn database() -> Database {
        let mut db = Database::new();
        let id = {
            let mut root = db.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected(fields::TITLE, "site");
            entry.set_unprotected(fields::PASSWORD, "old-password");
            entry.set_protected(fields::URL, "protected-url");
            entry.set_unprotected("api-key", "key-value");
            entry.add_attachment("plain.key", Value::unprotected(b"PLAIN".to_vec()));
            entry.add_attachment("secret.key", Value::protected(b"SECRET".to_vec()));
            entry.add_attachment("old.key", Value::unprotected(b"OLD".to_vec()));
            entry.id()
        };
        db.entry_mut(id)
            .expect("just-created entry must exist")
            .edit_tracking(|entry| {
                entry.set_unprotected(fields::PASSWORD, "new-password");
                entry.as_mut().remove_attachment_by_name("old.key");
            });
        db
    }

    /// Every unprotected field value and attachment is empty afterwards,
    /// among every attachment the database holds.
    #[test]
    fn the_wipe_empties_every_unprotected_value() {
        let mut db = database();
        assert_eq!(
            field(&db, fields::PASSWORD).as_deref(),
            Some("new-password")
        );

        wipe(&mut db);

        for key in [fields::TITLE, fields::PASSWORD, "api-key"] {
            assert_eq!(field(&db, key).as_deref(), Some(""), "{key}");
        }
        let attachments: Vec<_> = db.iter_all_attachments().collect();
        assert!(attachments.len() >= 2, "{} attachments", attachments.len());
        for attachment in attachments {
            if !attachment.data.is_protected() {
                assert!(attachment.data.get().is_empty());
            }
        }
    }

    /// A protected value is not touched: its `SecretBox` wipes it when it
    /// drops.
    #[test]
    fn the_wipe_leaves_protected_values_to_their_secret_box() {
        let mut db = database();

        wipe(&mut db);

        assert_eq!(field(&db, fields::URL).as_deref(), Some("protected-url"));
        let protected: Vec<_> = db
            .iter_all_attachments()
            .filter(|attachment| attachment.data.is_protected())
            .map(|attachment| attachment.data.get().clone())
            .collect();
        assert_eq!(protected, [b"SECRET".to_vec()]);
    }

    /// The residual: an entry's old versions are out of reach, so the
    /// password the entry had before keeps its plaintext after the wipe.
    /// `keepass` has no mutable access to an entry's history; the day this
    /// test fails is the day it has, and the wipe should reach it.
    #[test]
    fn an_old_version_of_an_entry_keeps_its_plaintext() {
        let mut db = database();

        wipe(&mut db);

        let entry = db
            .iter_all_entries()
            .next()
            .expect("the entry is still there");
        let history = entry.history.as_ref().expect("the edit left a version");
        let old: Vec<_> = history
            .get_entries()
            .iter()
            .filter_map(|old| old.fields.get(fields::PASSWORD))
            .map(|value| value.get().clone())
            .collect();
        assert_eq!(old, ["old-password"]);
    }

    /// Reads go through a `Decrypted` as through the database.
    #[test]
    fn a_decrypted_database_reads_like_the_database() {
        let decrypted = Decrypted::new(database());

        assert_eq!(decrypted.num_entries(), 1);
        assert_eq!(field(&decrypted, "api-key").as_deref(), Some("key-value"));
    }
}
