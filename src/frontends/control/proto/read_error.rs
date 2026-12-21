//! What `list`, `ssh_keys`, `passkeys` and `icons` fail with. They read what the
//! unlocked databases hold in memory, so they can only fail on *which*
//! database was asked for, never on reading one.

use super::error::{ErrorCode, ErrorFields};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    UnknownDb {
        db: String,
    },
    /// Named a database that is configured but currently locked. Only
    /// reachable when the request named one: a request for every database
    /// skips locked ones rather than failing.
    Locked {
        db: String,
    },
    /// The database's file changed on disk since it was unlocked. The
    /// database is dropped by the time this is returned.
    Stale {
        db: String,
    },
}

impl ReadError {
    pub(super) fn fields(&self) -> ErrorFields<'_> {
        match self {
            ReadError::UnknownDb { db } => ErrorFields::new(ErrorCode::UnknownDb).db(db),
            ReadError::Locked { db } => ErrorFields::new(ErrorCode::Locked).db(db),
            ReadError::Stale { db } => ErrorFields::new(ErrorCode::Stale)
                .db(db)
                .detail("database changed on disk"),
        }
    }
}
