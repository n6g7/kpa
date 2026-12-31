//! `passkeys`: what the unlocked databases hold in the way of passkeys, for
//! `kpa passkeys`. A scan of unlocked databases, so like `list` it can only
//! fail on *which* database was asked for.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::Confirm;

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
/// skipped. Titles, site ids and account names are database content: they reach
/// the same-uid requester of this request, who escapes them before a terminal
/// sees them (`output::escape_one_line`), and never the daemon's log. A
/// credential id, a user handle and a key are in no field.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PasskeysReport {
    /// In config order of the databases, then entry order.
    pub passkeys: Vec<WirePasskey>,
    pub skipped: Vec<WireSkippedPasskey>,
    /// The databases whose passkeys are in the report but are not served to the
    /// browser, because they don't set `serve_passkeys`: what turning it on
    /// would serve. In config order. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_served: Vec<String>,
    /// Configured databases a request for all of them could not scan.
    /// Omitted when empty, and always for a request that named one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locked: Vec<String>,
    /// How many passkeys each of the `locked` databases that serve passkeys
    /// held at its last unlock, which is what kpa kept of it (a count, and
    /// nothing about them). A locked database with nothing kept is not here,
    /// and neither is one that doesn't serve passkeys. Omitted when empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub at_last_unlock: BTreeMap<String, usize>,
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
    /// How a sign-in with it is approved: the `confirm` of its site's
    /// `[[database.passkey]]` in its database, `"always"` where there is none,
    /// as it is for a database that doesn't set `serve_passkeys`, which can
    /// have none. A report without one says `"always"`, which is what a daemon
    /// that sends none applies, whatever the config's default is.
    #[serde(default = "always")]
    pub confirm: Confirm,
    /// Whether a page of its site that waits for a passkey is answered by it:
    /// the `autofill` of its site's `[[database.passkey]]` in its database,
    /// `false` where there is none, as it is for a database that doesn't set
    /// `serve_passkeys`. A report without one says `false`.
    #[serde(default)]
    pub autofill: bool,
}

fn always() -> Confirm {
    Confirm::Always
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
