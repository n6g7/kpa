//! Reading the unlocked databases a request covers, which `list`, `ssh_keys`
//! and `passkeys` all do: the names, the locked and the stale, and the idle
//! timer are decided here, once, and each op says only what it reads of one
//! database.

use super::Api;
use super::proto::ReadError;
use crate::databases::Open;

impl Api {
    /// Reads the database `db` names, or every configured one if it is
    /// `None`: `read` gets each that is unlocked, in config order, and a
    /// database it was given then counts as activity.
    ///
    /// A request for every database skips the locked ones and returns their
    /// names. One that names a database fails on it if it is locked, as it does
    /// if it is unknown. A stale database fails the whole request, naming the
    /// first one; any stale ones after it are locked too.
    pub(super) fn read_covered(
        &self,
        db: Option<&str>,
        mut read: impl FnMut(&str, &Open<'_>),
    ) -> Result<Vec<String>, ReadError> {
        let names = match db {
            Some(name) => {
                if !self.names().contains(&name) {
                    return Err(ReadError::UnknownDb {
                        db: name.to_string(),
                    });
                }
                vec![name]
            }
            None => self.names(),
        };
        let mut locked = Vec::new();
        self.each_open(
            &names,
            |name, mut open| {
                read(name, &open);
                open.touch();
            },
            |name| locked.push(name.to_string()),
        )
        .map_err(|db| ReadError::Stale { db })?;
        if let (Some(db), [_]) = (db, locked.as_slice()) {
            return Err(ReadError::Locked { db: db.to_string() });
        }
        Ok(locked)
    }
}
