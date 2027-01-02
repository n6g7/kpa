//! The fill service's front end (`docs/android.md` § 6.2, § 6.4): what a form
//! is offered, and the values of the entry the user picked. Kotlin draws the
//! suggestions and the request screen and hands the values to the system.
//!
//! A request Kotlin makes of the fill service is held here by number, with
//! what it is for and the fields to fill, so that the request screen, which
//! another intent starts, names the request and nothing else about it.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use kpa_core::databases::{Entry, OpenError, fields};
use kpa_core::log;
use kpa_core::logins::{
    Closeness, Field, Query, fillable, offered, offered_to_app, order_found, order_offered,
    sort_key, unprotected,
};
use kpa_core::otp;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::detect::detect;
use super::form::{DetectedFields, FlatForm};
use super::shown::shown;
use crate::requesters::Target;
use crate::session::Session;

/// The requests held at once. The system shows one form at a time, and an
/// older one's suggestions go stale as it is replaced.
const MAX_HELD: usize = 16;
/// The matches one offer lists: the rest are found with `Search kpa`.
const MAX_MATCHES: usize = 20;
/// The entries one search lists.
const MAX_FOUND: usize = 200;

/// What a fill request is for and which fields it fills.
struct Held {
    target: Target,
    fields: DetectedFields,
}

#[derive(Default)]
struct Requests {
    next: u64,
    held: VecDeque<(u64, Arc<Held>)>,
}

impl Requests {
    /// Numbers start from a random point for each process: the system keeps
    /// suggestions that name a request past kpa's process, and a number a new
    /// process hands out again must not reach a request it wasn't made for.
    fn new() -> Self {
        use std::hash::{BuildHasher, Hasher};
        let start = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        Self {
            // Room to count up from, and never 0.
            next: (start >> 2) | 1,
            held: VecDeque::new(),
        }
    }

    fn hold(&mut self, held: Held) -> u64 {
        self.next += 1;
        if self.held.len() == MAX_HELD {
            self.held.pop_front();
        }
        self.held.push_back((self.next, Arc::new(held)));
        self.next
    }

    fn get(&self, request: u64) -> Option<Arc<Held>> {
        self.held
            .iter()
            .find(|(number, _)| *number == request)
            .map(|(_, held)| Arc::clone(held))
    }
}

/// One entry of an unlocked database, as a suggestion or a row of the search
/// list shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Suggestion {
    pub database: String,
    /// The entry's UUID.
    pub entry: String,
    /// The entry's title, escaped and cut.
    pub title: String,
    /// The entry's username, escaped and cut; empty if it has none.
    pub username: String,
}

/// What a form is offered.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Offer {
    /// Names the request to [`Fill::offer`], [`Fill::search`] and
    /// [`Fill::answer`].
    pub request: u64,
    pub fields: DetectedFields,
    /// The entries that match the requester, in the order they are shown.
    pub matches: Vec<Suggestion>,
    /// The locked databases that serve logins, each of which the user can
    /// unlock.
    pub locked: Vec<String>,
}

/// One field's value, for the system to fill.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FilledField {
    pub autofill_id: u32,
    pub value: String,
}

// The value is a password or a code: a log line or a failed test doesn't print it.
impl std::fmt::Debug for FilledField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilledField")
            .field("autofill_id", &self.autofill_id)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Why no values were given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error, thiserror::Error)]
pub enum FillError {
    /// The request is no longer held: the system asked again, or kpa's
    /// process began again.
    #[error("the request is gone")]
    Gone,
    /// The database isn't there to read: it is locked, its file changed, or it
    /// doesn't serve logins.
    #[error("the database is not available")]
    Unavailable,
    /// There is no such entry, or it isn't one this request may fill.
    #[error("no such entry")]
    NotFound,
    /// The entry has none of the values the form has fields for.
    #[error("nothing to fill")]
    NothingToFill,
}

/// The fill service's front end. A form's request is made by [`Fill::respond`]
/// and named by its number from then on; the last 16 are held, each with what
/// the form is for and its detected fields and no secret, and the oldest goes
/// when another comes. Nothing ends a request: a request that isn't asked
/// about again is forgotten in its turn.
#[derive(uniffi::Object)]
pub struct Fill {
    session: Arc<Session>,
    requests: Mutex<Requests>,
}

impl Fill {
    pub(crate) fn new(session: Arc<Session>) -> Arc<Fill> {
        Arc::new(Fill {
            session,
            requests: Mutex::new(Requests::new()),
        })
    }

    fn held(&self, request: u64) -> Option<Arc<Held>> {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(request)
    }
}

#[uniffi::export]
impl Fill {
    /// Makes a request for the form and says what it is offered, or `None`,
    /// with no request made, for a form that has none of the fields, is for
    /// no page or app, or for which no database serves logins: the system is
    /// shown nothing. `certificates` are the SHA-256 digests of the signing
    /// certificates of `form.package_name`.
    pub fn respond(&self, form: FlatForm, certificates: Vec<Vec<u8>>) -> Option<Offer> {
        let fields = detect(&form.fields)?;
        let target = form.target(&certificates)?;
        let databases = self.session.databases();
        if !databases.served().iter().any(|db| db.serves.logins) {
            return None;
        }
        let request = self
            .requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .hold(Held { target, fields });
        self.offer(request)
    }

    /// The offer of a request `respond` made, again, as the databases are now:
    /// after an unlock, the entries of the database unlocked are in it. `None`
    /// if the request is gone.
    pub fn offer(&self, request: u64) -> Option<Offer> {
        let held = self.held(request)?;
        let databases = self.session.databases();
        let mut listed: Vec<(Closeness, String, Suggestion)> = Vec::new();
        let mut locked = Vec::new();
        for served in databases.served().iter().filter(|db| db.serves.logins) {
            match databases.open(&served.name) {
                Ok(open) => listed.extend(open.entries().filter_map(|entry| {
                    let (closeness, has) = offered_to(&entry, &held.target)?;
                    if !fills_something(&held.fields, &has) {
                        return None;
                    }
                    let suggestion = suggestion(&served.name, &entry);
                    Some((closeness, sort_key(Some(&suggestion.title)), suggestion))
                })),
                Err(OpenError::Locked | OpenError::Stale) => locked.push(served.name.clone()),
                Err(OpenError::UnknownDb) => {}
            }
        }
        order_offered(&mut listed);
        Some(Offer {
            request,
            fields: held.fields.clone(),
            matches: listed
                .into_iter()
                .take(MAX_MATCHES)
                .map(|(_, _, suggestion)| suggestion)
                .collect(),
            locked,
        })
    }

    /// Every entry of the unlocked databases that serve logins that a fill
    /// could take something from, whatever the requester, or only those that
    /// the words of `query` find. The match rule is skipped and nothing else
    /// (`docs/browser.md` § 5.5).
    pub fn search(&self, request: u64, query: String) -> Vec<Suggestion> {
        if self.held(request).is_none() {
            return Vec::new();
        }
        let query = Query::parse(&query);
        let wanted = |entry: &Entry<'_>| query.as_ref().is_none_or(|query| query.matches(entry));
        let databases = self.session.databases();
        let mut found: Vec<(Option<Closeness>, String, Suggestion)> = Vec::new();
        for served in databases.served().iter().filter(|db| db.serves.logins) {
            if let Ok(open) = databases.open(&served.name) {
                found.extend(open.entries().filter_map(|entry| {
                    fillable(&entry)?;
                    wanted(&entry).then_some(())?;
                    let suggestion = suggestion(&served.name, &entry);
                    Some((None, sort_key(Some(&suggestion.title)), suggestion))
                }));
            }
        }
        order_found(&mut found);
        found
            .into_iter()
            .take(MAX_FOUND)
            .map(|(_, _, suggestion)| suggestion)
            .collect()
    }

    /// The values of the form's fields that the entry has, if the entry is
    /// one the request may fill: it still matches what the request is for, or
    /// `from_search` says the user picked it from [`Fill::search`]'s list (as
    /// the browser extension's fill says it), which skips that and nothing
    /// else. Only the fields the form has leave: never the
    /// notes, another field, an attachment or the seed. The answer counts as
    /// activity for its database, and is logged: the fields, the entry's
    /// title and the database, never the page or the app.
    ///
    /// The values come from the entry at this moment, and the seed's code is
    /// the one of now. They are text Kotlin hands the system and drops. The
    /// copies Rust keeps while it reads the entry are wiped; the ones in the
    /// record it returns, and the buffer that carries them to Kotlin, are not.
    pub fn answer(
        &self,
        request: u64,
        database: String,
        entry: String,
        from_search: bool,
    ) -> Result<Vec<FilledField>, FillError> {
        let held = self.held(request).ok_or(FillError::Gone)?;
        let databases = self.session.databases();
        if !databases
            .served()
            .iter()
            .any(|db| db.name == database && db.serves.logins)
        {
            return Err(FillError::Unavailable);
        }
        let uuid = Uuid::parse_str(&entry).map_err(|_| FillError::NotFound)?;
        let mut open = databases.open(&database).map_err(|err| match err {
            OpenError::UnknownDb => FillError::NotFound,
            OpenError::Locked | OpenError::Stale => FillError::Unavailable,
        })?;
        let (values, title) = {
            let entry = open.entry(uuid).ok_or(FillError::NotFound)?;
            let has = if from_search {
                fillable(&entry)
            } else {
                offered_to(&entry, &held.target).map(|(_, has)| has)
            }
            .ok_or(FillError::NotFound)?;
            let mut values: Vec<(&'static str, u32, Zeroizing<String>)> = Vec::new();
            for (field, name, id) in [
                (Field::Username, "username", held.fields.username),
                (Field::Password, "password", held.fields.password),
                (Field::Totp, "totp", held.fields.one_time_code),
            ] {
                let Some(id) = id.filter(|_| has.contains(&field)) else {
                    continue;
                };
                if let Some(value) = value(&entry, field) {
                    values.push((name, id, value));
                }
            }
            let title = unprotected(&entry, fields::TITLE)
                .map(str::to_owned)
                .unwrap_or_else(|| uuid.to_string());
            (values, title)
        };
        if values.is_empty() {
            return Err(FillError::NothingToFill);
        }
        open.touch();
        drop(open);
        let names: Vec<&str> = values.iter().map(|(name, _, _)| *name).collect();
        log::info(format_args!(
            "filled {} of {:?} from {database:?}{}",
            names.join(", "),
            shown(&title),
            if from_search { ", found by search" } else { "" }
        ));
        Ok(values
            .into_iter()
            .map(|(_, autofill_id, value)| FilledField {
                autofill_id,
                value: value.as_str().to_owned(),
            })
            .collect())
    }
}

/// How closely `entry` matches what the request is for, and what a fill
/// could take from it.
fn offered_to(entry: &Entry<'_>, target: &Target) -> Option<(Closeness, Vec<Field>)> {
    let offered = match target {
        Target::Page(origin) => offered(entry, origin),
        Target::App(package) => offered_to_app(entry, package),
    }?;
    Some((offered.closeness, offered.has))
}

/// Whether an entry with `has` gives a value to one of the form's fields.
fn fills_something(fields: &DetectedFields, has: &[Field]) -> bool {
    (fields.username.is_some() && has.contains(&Field::Username))
        || (fields.password.is_some() && has.contains(&Field::Password))
        || (fields.one_time_code.is_some() && has.contains(&Field::Totp))
}

fn suggestion(database: &str, entry: &Entry<'_>) -> Suggestion {
    Suggestion {
        database: database.to_owned(),
        entry: entry.uuid().to_string(),
        title: shown(unprotected(entry, fields::TITLE).unwrap_or("(no title)")),
        username: shown(unprotected(entry, fields::USERNAME).unwrap_or("")),
    }
}

/// The value of `field` of `entry`, `None` where there is none to give: the
/// entry has no such field, or its seed makes no code.
fn value(entry: &Entry<'_>, field: Field) -> Option<Zeroizing<String>> {
    let key = match field {
        Field::Username => fields::USERNAME,
        Field::Password => fields::PASSWORD,
        Field::Totp => return otp::code(entry),
    };
    entry
        .fields()
        .find(|stored| stored.key == key)
        .and_then(|stored| stored.value.shareable())
        .map(|text| Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests;
