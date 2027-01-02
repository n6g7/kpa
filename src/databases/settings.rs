//! What a [`Databases`](super::Databases) is built from. The app that runs
//! it makes these from whatever it keeps its settings in (on the desktop, the
//! config file), and the core reads nothing else.

use std::sync::Arc;
use std::time::Duration;

use super::source::Source;

/// Every database, and the one idle timeout.
pub struct Settings {
    /// In the order the core lists them in.
    pub databases: Vec<DatabaseSettings>,
    /// How long an unlocked database may go unused before the core locks it.
    /// One timeout, for every database.
    pub idle_timeout: Duration,
}

/// One database.
pub struct DatabaseSettings {
    /// What requests call the database. Unique among the databases.
    pub name: String,
    /// Where the database's bytes come from.
    pub source: Arc<dyn Source>,
    /// Where the keyfile's bytes come from, if it has one. `None` means
    /// password only.
    pub keyfile: Option<Arc<dyn Source>>,
    pub serves: Serves,
}

/// What a database is offered for. A database that serves nothing is
/// still unlocked, listed and locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Serves {
    /// Its logins are offered for a page or an app.
    pub logins: bool,
    /// Its passkeys sign a page in.
    pub passkeys: bool,
}

/// A database's name and what it serves, as [`Databases::served`] lists them:
/// what a front end may know of a database without knowing where it is read
/// from.
///
/// [`Databases::served`]: super::Databases::served
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    pub name: String,
    pub serves: Serves,
}
