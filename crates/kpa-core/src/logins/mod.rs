//! Login matching: which of an open database's entries are offered for a
//! page, how closely each matches, which a typed query finds, and in what
//! order they are shown (`docs/browser.md` §§ 4.1 to 4.5).
//!
//! An Android app is matched by its package instead (`docs/android.md` § 6.2).
//!
//! It takes the page origin (read by `web_origin`) and an entry the caller
//! reads from an open database, and returns a decision. It reads no
//! database, asks no one and knows nothing of any front end's wire types.

mod apps;
mod matching;
mod order;
mod search;
mod urls;

use crate::databases::Entry;

pub use apps::{AppPackage, offered_to_app};
pub use matching::{Closeness, Field, Offered, fillable, offered};
pub use order::{order_found, order_offered, sort_key};
pub use search::{Hit, Query, find};

/// The value of the entry's field `key`, unless the user marked it protected
/// in their KeePass client: what is shown or logged of an entry leaves a
/// protected field out.
pub fn unprotected<'a>(entry: &'a Entry<'_>, key: &str) -> Option<&'a str> {
    entry
        .fields()
        .find(|field| field.key == key && !field.protected)
        .and_then(|field| field.value.shareable())
}
