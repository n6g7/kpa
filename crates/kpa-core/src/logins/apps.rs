//! Which entries are offered to an Android app, by its package
//! (`docs/android.md` § 6.2). Pure: an entry and a package in, a decision
//! out. The entry names the packages it is for in an `androidapp://<package>`
//! URL among its URLs, as Keepass2Android writes it, or in an `AndroidApp`
//! or `AndroidApp_<n>` field, as KeePassDX writes it. Matching an entry to a
//! page origin (`matching`) ignores both.

use super::matching::{Closeness, Offered, fillable};
use super::urls::url_texts;
use crate::databases::Entry;

/// The scheme of the URL that names an app's package.
const APP_URL_PREFIX: &str = "androidapp://";

/// The field that names a package; `AndroidApp_1`, … name more.
const APP_FIELD: &str = "AndroidApp";

/// Android's longest package name.
const MAX_LEN: usize = 255;

/// An Android package name: the one the system reports for the app that
/// asks. Dot-separated segments, at least two, each starting with a letter and
/// made of ASCII letters, digits and `_`. Case counts: `com.Example` and
/// `com.example` are two apps.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AppPackage(String);

impl AppPackage {
    /// `None` for text that is not a package name.
    pub fn parse(text: &str) -> Option<AppPackage> {
        let valid = text.len() <= MAX_LEN
            && text.split('.').count() >= 2
            && text.split('.').all(|segment| {
                let mut chars = segment.chars();
                chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                    && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
            });
        valid.then(|| AppPackage(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether `entry` is offered to the app with package `package`, and as
/// what: the entry names the package, and is [`fillable`]. Every such entry
/// is equally close, so an app's entries are ordered by title. The database
/// being unlocked and serving logins is for the caller to check.
pub fn offered_to_app(entry: &Entry<'_>, package: &AppPackage) -> Option<Offered> {
    let has = fillable(entry)?;
    names_package(entry, package).then_some(Offered {
        closeness: Closeness(0),
        has,
    })
}

/// Whether the entry names `package`, in a URL or a field, protected ones
/// included: the text is only compared here, and only the fact of a match
/// leaves.
fn names_package(entry: &Entry<'_>, package: &AppPackage) -> bool {
    let in_url = url_texts(entry, true)
        .into_iter()
        .filter_map(package_of_url)
        .any(|named| named == package.as_str());
    in_url
        || entry
            .fields()
            .filter(|field| is_app_field(field.key))
            .filter_map(|field| field.value.shareable())
            .any(|value| value.trim() == package.as_str())
}

/// The package an `androidapp://<package>` URL names. The scheme is not
/// case-sensitive; the package is.
fn package_of_url(text: &str) -> Option<&str> {
    let text = text.trim();
    let scheme = text.get(..APP_URL_PREFIX.len())?;
    if !scheme.eq_ignore_ascii_case(APP_URL_PREFIX) {
        return None;
    }
    let rest = &text[APP_URL_PREFIX.len()..];
    Some(rest.split(['/', '?', '#']).next().unwrap_or(rest))
}

/// Whether `key` is `AndroidApp` or `AndroidApp_<n>`.
fn is_app_field(key: &str) -> bool {
    match key.strip_prefix(APP_FIELD) {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('_')
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::databases::Databases;
    use crate::databases::testing::TestEntry;
    use crate::logins::{Field, offered};
    use crate::web_origin::Origin;

    fn package(text: &str) -> AppPackage {
        AppPackage::parse(text).expect("a package")
    }

    fn offered_for(entry: TestEntry, app: &str) -> Option<Offered> {
        let databases = Databases::with_entries_for_test(vec![entry]);
        let open = databases.open("personal").expect("unlocked");
        offered_to_app(&open.entries().next().expect("the entry"), &package(app))
    }

    fn login(entry: TestEntry) -> TestEntry {
        entry
            .field("UserName", "alice")
            .field("Password", "hunter2")
    }

    #[test]
    fn a_package_is_dotted_segments_that_start_with_a_letter() {
        for ok in [
            "com.example",
            "com.example.app_2",
            "com.citrix.Receiver",
            "a.b",
        ] {
            assert!(AppPackage::parse(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "example",
            "com.",
            ".com",
            "com..app",
            "com.2app",
            "com.ex ample",
            "com.exämple",
            "com.example\n",
            "com.example/..",
        ] {
            assert!(AppPackage::parse(bad).is_none(), "{bad:?}");
        }
        let long = format!("com.{}", "a".repeat(252));
        assert!(AppPackage::parse(&long).is_none());
        assert!(AppPackage::parse(&long[..255]).is_some());
    }

    #[test]
    fn an_androidapp_url_names_a_package_as_keepass2android_writes_it() {
        for url in [
            "androidapp://com.example.app",
            "  AndroidApp://com.example.app/ ",
        ] {
            let entry = login(TestEntry::new("app").field("URL", url));
            let offered = offered_for(entry, "com.example.app").expect(url);
            assert_eq!(offered.has, [Field::Username, Field::Password]);
        }
    }

    #[test]
    fn an_extra_url_or_a_protected_one_names_a_package_too() {
        let entry = login(
            TestEntry::new("app")
                .field("URL", "https://example.com")
                .protected_field("KP2A_URL_1", "androidapp://com.example.app"),
        );
        assert!(offered_for(entry, "com.example.app").is_some());
    }

    #[test]
    fn an_androidapp_field_names_a_package_as_keepassdx_writes_it() {
        for key in ["AndroidApp", "AndroidApp_1", "AndroidApp_12"] {
            let entry = login(TestEntry::new("app").field(key, " com.example.app "));
            assert!(offered_for(entry, "com.example.app").is_some(), "{key}");
        }
        for key in [
            "androidapp",
            "AndroidApps",
            "AndroidApp_",
            "AndroidApp_x",
            "MyAndroidApp",
        ] {
            let entry = login(TestEntry::new("app").field(key, "com.example.app"));
            assert!(offered_for(entry, "com.example.app").is_none(), "{key}");
        }
    }

    #[test]
    fn a_package_matches_exactly() {
        let entry = || login(TestEntry::new("app").field("URL", "androidapp://com.example.app"));
        for other in [
            "com.example",
            "com.example.app.debug",
            "com.example.ap",
            "com.Example.app",
        ] {
            assert!(offered_for(entry(), other).is_none(), "{other}");
        }
        let longer = login(TestEntry::new("app").field("URL", "androidapp://com.example.app.evil"));
        assert!(offered_for(longer, "com.example.app").is_none());
    }

    #[test]
    fn a_web_url_is_no_package() {
        let entry = login(TestEntry::new("site").field("URL", "https://com.example.app"));
        assert!(offered_for(entry, "com.example.app").is_none());
    }

    #[test]
    fn an_entry_that_may_not_be_filled_is_not_offered() {
        let named = |entry: TestEntry| entry.field("URL", "androidapp://com.example.app");
        let recycled = named(login(TestEntry::new("a")).in_recycle_bin());
        let hidden = named(login(TestEntry::new("a")).hidden_from_browsers());
        let empty = named(TestEntry::new("a").field("Notes", "n"));
        for entry in [recycled, hidden, empty] {
            assert!(offered_for(entry, "com.example.app").is_none());
        }
    }

    /// The browser extension's answers don't change: an entry for an app is
    /// offered to no page, whatever else it holds.
    #[test]
    fn an_entry_for_an_app_is_offered_to_no_page() {
        let entry = login(
            TestEntry::new("app")
                .field("URL", "androidapp://com.example.app")
                .field("KP2A_URL", "androidapp://com.example.other")
                .field("AndroidApp", "com.example.app")
                .field("AndroidApp_1", "example.com"),
        );
        let databases = Databases::with_entries_for_test(vec![entry]);
        let open = databases.open("personal").expect("unlocked");
        let entry = open.entries().next().expect("the entry");
        for origin in [
            "https://example.com",
            "https://com.example.app",
            "http://example.com",
        ] {
            let page = Origin::parse(origin).unwrap();
            assert!(offered(&entry, &page).is_none(), "{origin}");
        }
    }
}
