//! Reading the unlocked databases a request covers, which `list`, `ssh_keys`
//! and `passkeys` all do: the names, the locked and the stale are decided
//! here, once, and each op says only what it reads of one database, and
//! whether that counts as activity.

use super::Api;
use super::proto::ReadError;
use kpa_core::databases::{Open, OpenError};

impl Api {
    /// Reads the database `db` names, or every configured one if it is
    /// `None`: `read` gets each that is unlocked, in config order. Reading one
    /// does not reset its idle timer: `read` does that, with `touch`, for an
    /// op that counts as activity.
    ///
    /// A request for every database skips the locked ones and returns their
    /// names. One that names a database fails on it if it is locked, as it does
    /// if it is unknown. A stale database fails the whole request, naming the
    /// first one; any stale ones after it are locked too.
    pub(super) fn read_covered(
        &self,
        db: Option<&str>,
        mut read: impl FnMut(&str, &mut Open<'_>),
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
            |name, mut open| read(name, &mut open),
            |name| locked.push(name.to_string()),
        )
        .map_err(|db| ReadError::Stale { db })?;
        if let (Some(db), [_]) = (db, locked.as_slice()) {
            return Err(ReadError::Locked { db: db.to_string() });
        }
        Ok(locked)
    }

    /// Reads each of `names` in order: `read` gets each one that is
    /// unlocked, `locked` each that is not. The first stale one fails the
    /// whole read, naming it, rather than being skipped as if it were
    /// locked; the stale ones after it are locked too.
    fn each_open(
        &self,
        names: &[&str],
        mut read: impl FnMut(&str, Open<'_>),
        mut locked: impl FnMut(&str),
    ) -> Result<(), String> {
        for (index, name) in names.iter().enumerate() {
            match self.databases.open(name) {
                Ok(open) => read(name, open),
                Err(OpenError::Stale) => {
                    self.databases
                        .drop_stale(names[index + 1..].iter().copied());
                    return Err(name.to_string());
                }
                Err(OpenError::Locked) => locked(name),
                Err(OpenError::UnknownDb) => {}
            }
        }
        Ok(())
    }
}
