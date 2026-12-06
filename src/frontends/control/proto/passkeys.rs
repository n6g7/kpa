//! `passkeys`: what the unlocked databases hold in the way of passkeys
//! (`docs/passkeys.md` § 4.1, § 7), for `kpa passkeys`. A scan of unlocked
//! databases, so like `list` it can only fail on *which* database was asked
//! for.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::error::{ErrorCode, ErrorFields};

/// What `{"op":"passkeys", ...}` carries; `Op::Passkeys` wraps it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeysRequest {
    /// `None` covers every unlocked database, listing the locked ones in
    /// the report rather than failing on them, as `list` skips them.
    /// Omitted from the wire rather than sent as `null`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db: Option<String>,
}

/// What the scan found: the passkeys kpa can serve and the entries it
/// skipped. Titles, site ids and account names are vault content: they reach
/// the same-uid caller of this request, who escapes them before a terminal
/// sees them (`output::escape_one_line`), and never the daemon's log. A
/// credential id, a user handle and a key are in no field.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PasskeysReport {
    /// In config order of the databases, then entry order.
    pub passkeys: Vec<WirePasskey>,
    pub skipped: Vec<WireSkippedPasskey>,
    /// Configured databases a request for all of them could not scan.
    /// Omitted when empty, and always for a request that named one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locked: Vec<String>,
}

/// One passkey in a database: what `passkeys` reports for each one found.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WirePasskey {
    /// The database it was found in. A passkey held by two databases is
    /// reported once for each.
    pub db: String,
    /// The entry's uuid.
    pub entry: Uuid,
    /// The site's id, such as `github.com`: absent when the user marked it
    /// protected, as `list` leaves out a protected title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// The account: the passkey's username, else the entry's username, else
    /// its title, one the user didn't mark protected, else the entry's uuid.
    pub account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// What the key signs with: `ES256`, `EdDSA` or `RS256`.
    pub algorithm: String,
}

/// One entry that holds a passkey and is not served.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireSkippedPasskey {
    pub db: String,
    /// The entry's uuid.
    pub entry: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Why, in words.
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeysError {
    UnknownDb {
        db: String,
    },
    /// A locked database has nothing to scan. Only a request that named the
    /// database fails on it.
    Locked {
        db: String,
    },
    /// The database's file changed on disk since it was unlocked. The
    /// database is dropped by the time this is returned.
    Stale {
        db: String,
    },
}

impl PasskeysError {
    pub(super) fn fields(&self) -> ErrorFields<'_> {
        match self {
            PasskeysError::UnknownDb { db } => ErrorFields::new(ErrorCode::UnknownDb).db(db),
            PasskeysError::Locked { db } => ErrorFields::new(ErrorCode::Locked).db(db),
            PasskeysError::Stale { db } => ErrorFields::new(ErrorCode::Stale)
                .db(db)
                .detail("database changed on disk"),
        }
    }
}
